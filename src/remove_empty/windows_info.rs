/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * What the Windows system returns to the Windows backend of the removal,
 * read and judged in safe, pure functions: the constants of the Windows
 * SDK, the structures the system fills (read from bytes), its failures
 * (turned into the errors the walk understands), and every decision taken
 * on them. Compiled on Windows and in every test build, so that each line
 * is tested on every platform.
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

//! What the Windows system returns, read and judged in safe, pure functions.
//!
//! The Windows backend (`windows.rs`) is glue: it asks the system, through
//! the one module that may use unsafe code (`windows/system.rs`), and hands
//! every answer to a function of this module, which reads it and decides.
//! Nothing here calls the system or depends on Windows, so this module is
//! compiled on every platform for the tests, and every decision the backend
//! takes (how a listing goes on, when a disposition falls back to the
//! classic one, what an `NTSTATUS` means to the walk, what counts as a named
//! stream) is tested everywhere, including the branches that no file system
//! at hand can stage: a file system without the identifier class, one
//! without POSIX deletion, a malformed answer.
//!
//! The structures are read from bytes with `from_le_bytes`, at the offsets
//! of the Windows SDK; every Windows architecture is little-endian. A
//! structure that runs past the bytes returned is an error, never a guess.
//!
//! The constants are written out with the values of the Windows SDK
//! (`winnt.h`, `winbase.h`, `winerror.h`, `ntstatus.h`, `ntifs.h`), because
//! the bindings of `windows-sys` exist on Windows alone; on Windows,
//! `windows/system.rs` checks at compile time that every value it passes to
//! the system equals the binding's own.

// Elsewhere this module is compiled for its tests alone, and what only the
// Windows backend uses (most of the constants) is used by nothing there.
#![cfg_attr(
    not(windows),
    allow(
        dead_code,
        reason = "outside Windows the module is compiled for its tests, and the Windows backend that uses the rest is not"
    )
)]

use std::cell::Cell;
use std::collections::HashMap;
use std::io;
use std::sync::{Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::backend::{
    CHANGED, DENIED, IN_USE, Identity, LINGERING, LOADED, MOVED, Meta, READ_ONLY, Refusal,
    SHARE_DENIED, UNANSWERED, UNREAD, UNTIMED, WAITED, WRITE_PROTECTED, being_deleted, refusal,
    refused,
};
use crate::is_junk::{FileKind, windows_kind};

// --- Access rights (winnt.h) --------------------------------------------------

/// `FILE_LIST_DIRECTORY`: the right to list a directory (for a file, the
/// right to read its data, which is why no file is ever opened with it).
pub(crate) const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
/// `FILE_READ_ATTRIBUTES`: the right to read an object's attributes, which
/// a folder's `FILE_LIST_DIRECTORY` grants for its entries.
pub(crate) const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
/// `FILE_READ_DATA`: the right to read a file's content (with which a
/// companion `._NAME` is read off macOS: the owner's decision 14).
pub(crate) const FILE_READ_DATA: u32 = 0x0000_0001;
/// `DELETE`: the right to delete (or rename) an object, which a folder's
/// `FILE_DELETE_CHILD` grants for its entries.
pub(crate) const DELETE: u32 = 0x0001_0000;
/// `SYNCHRONIZE`: the right that synchronous I/O needs. Only the entry's own
/// access control list grants it (finding PC3 of the review of the Windows
/// engines), so it is asked for only where a handle is listed.
pub(crate) const SYNCHRONIZE: u32 = 0x0010_0000;

/// The access with which a directory to be walked is opened: listing its
/// entries, reading its attributes, and synchronous I/O, which listing
/// through a handle needs.
pub(crate) const LISTING_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
/// The access with which an entry is examined: its attributes alone, which
/// conflicts with no other program's sharing and draws no scan.
pub(crate) const EXAMINING_ACCESS: u32 = FILE_READ_ATTRIBUTES;
/// The access with which an entry is deleted, and with which the check asks
/// whether it could be: exactly what `DeleteFileW` asks.
pub(crate) const DELETING_ACCESS: u32 = DELETE | FILE_READ_ATTRIBUTES;
/// The access with which a file's content is read: its data and its
/// attributes, and synchronisation, which a synchronous read needs.
pub(crate) const READING_ACCESS: u32 = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

// --- Sharing (winnt.h) ----------------------------------------------------------

/// `FILE_SHARE_READ`.
pub(crate) const FILE_SHARE_READ: u32 = 0x0000_0001;
/// `FILE_SHARE_WRITE`.
pub(crate) const FILE_SHARE_WRITE: u32 = 0x0000_0002;
/// `FILE_SHARE_DELETE`.
pub(crate) const FILE_SHARE_DELETE: u32 = 0x0000_0004;
/// The sharing of every open that examines or lists: a removal never stops
/// another program from reading, writing, renaming or deleting anything,
/// and the walk's own handle on a directory never stops that directory's
/// deletion.
pub(crate) const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// The sharing of the handle that deletes, and of the check's open that
/// stands for it: reading and writing, but **not deletion**, so that while
/// the handle is held nobody can rename the object out of its place or
/// delete it (finding RA4 of the review of the Windows engines), and the
/// object deleted is the one examined through that very handle. It is also
/// the sharing of every folder the walk holds (the parent of the target,
/// the target and every folder entered), which pins each where it is: no
/// other program can rename, move or delete it while it is held.
pub(crate) const SHARE_KEEP: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;
/// The sharing of the handle that deletes a file judged by its age or by
/// its contents (a `.tmp`, a `._NAME` read), and of the check's open that
/// stands for it: reading alone (review finding T1). FAT, exFAT, `ReFS` and
/// NTFS before Windows 10 1809 update a file's last write time only when
/// the handle that writes it closes (MS-FSA 2.1.4.17, note 43), so a file
/// being written can look old, and unchanged since; sharing no writing,
/// the open fails while any other program holds the file open to write it,
/// and the file is kept, refused as in use ([`IN_USE`]).
pub(crate) const SHARE_READ: u32 = FILE_SHARE_READ;
/// The sharing of the check's last open of a file on a volume where a
/// deletion takes effect only once every handle has closed: none at all, so
/// that the open fails if any other program holds the file with access to
/// its data or the right to delete it (see [`lingering`]).
pub(crate) const SHARE_NONE: u32 = 0;

// --- Options of NtOpenFile (ntifs.h) and attributes of the name ---------------

/// `FILE_DIRECTORY_FILE`: the object must be a directory.
pub(crate) const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
/// `FILE_SYNCHRONOUS_IO_NONALERT`: all I/O on the handle is synchronous.
pub(crate) const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
/// `FILE_NON_DIRECTORY_FILE`: the object must not be a directory.
pub(crate) const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
/// `FILE_COMPLETE_IF_OPLOCKED`: an open that breaks another program's
/// opportunistic lock completes at once (`STATUS_OPLOCK_BREAK_IN_PROGRESS`,
/// a success, or the sharing violation that the break was for) rather than
/// waiting, for as long as that program pleases, for it to acknowledge the
/// break (finding RS3 of the review of the Windows engines, and PW2 of the
/// final review). Passed on every open that shares no deletion (see
/// [`open_options`]): those are the opens that another program's handle can
/// conflict with, and so the opens that can wait on its lock.
pub(crate) const FILE_COMPLETE_IF_OPLOCKED: u32 = 0x0000_0100;
/// `FILE_OPEN_REPARSE_POINT`: a reparse point is opened itself, never
/// followed or recalled.
pub(crate) const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// `OBJ_CASE_INSENSITIVE`: names are matched as `CreateFileW` matches them
/// (a folder made case-sensitive matches them exactly whatever is asked).
pub(crate) const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;

// --- Flags of CreateFileW (winbase.h) -----------------------------------------

/// `FILE_FLAG_BACKUP_SEMANTICS`: what lets `CreateFileW` open a directory.
pub(crate) const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

// --- Attributes, reparse tags and file types ----------------------------------

/// `FILE_ATTRIBUTE_READONLY`.
pub(crate) const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
/// `FILE_ATTRIBUTE_DIRECTORY`.
pub(crate) const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
/// `FILE_ATTRIBUTE_REPARSE_POINT`.
pub(crate) const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
/// The bit of a reparse tag that makes it a name surrogate
/// (`IsReparseTagNameSurrogate`): a symbolic link, a junction, a volume
/// mount point. The standard library calls such a reparse point a symbolic
/// link, and so does the walk.
pub(crate) const NAME_SURROGATE: u32 = 0x2000_0000;
/// `FILE_TYPE_DISK` of `GetFileType`: a file or directory on a disk.
pub(crate) const FILE_TYPE_DISK: u32 = 1;
/// `FILE_TYPE_CHAR`: a character device (a console, `NUL`).
pub(crate) const FILE_TYPE_CHAR: u32 = 2;
/// `FILE_TYPE_PIPE`: a pipe or a socket.
pub(crate) const FILE_TYPE_PIPE: u32 = 3;

// --- Information classes --------------------------------------------------------

/// `FileBasicInfo` of `GetFileInformationByHandleEx`: the creation, last
/// access, last write and change times, and the attributes.
pub(crate) const FILE_BASIC_INFO: i32 = 0;
/// `FileStandardInfo` of `GetFileInformationByHandleEx`: sizes, links, and
/// whether a deletion is pending.
pub(crate) const FILE_STANDARD_INFO: i32 = 1;
/// `FileStreamInfo`: the data streams of an object.
pub(crate) const FILE_STREAM_INFO: i32 = 7;
/// `FileAttributeTagInfo`: the attributes and the reparse tag.
pub(crate) const FILE_ATTRIBUTE_TAG_INFO: i32 = 9;
/// `FileIdBothDirectoryInfo`: the next entries of a listing.
pub(crate) const FILE_ID_BOTH_DIRECTORY_INFO: i32 = 10;
/// `FileIdBothDirectoryRestartInfo`: a listing from its first entry.
pub(crate) const FILE_ID_BOTH_DIRECTORY_RESTART_INFO: i32 = 11;
/// `FileFullDirectoryInfo`: the next entries of a listing, for a file
/// system without the classes above.
pub(crate) const FILE_FULL_DIRECTORY_INFO: i32 = 14;
/// `FileFullDirectoryRestartInfo`: a listing from its first entry, likewise.
pub(crate) const FILE_FULL_DIRECTORY_RESTART_INFO: i32 = 15;
/// `FileIdInfo`: the 64-bit volume serial number and the 128-bit file
/// identifier.
pub(crate) const FILE_ID_INFO: i32 = 18;
/// `FileDispositionInformation` of `NtSetInformationFile`: the classic
/// deletion, which takes effect when the last handle closes.
pub(crate) const FILE_DISPOSITION_INFORMATION: i32 = 13;
/// `FileDispositionInformationEx`: the deletion with flags.
pub(crate) const FILE_DISPOSITION_INFORMATION_EX: i32 = 64;
/// `FILE_DISPOSITION_DELETE`.
pub(crate) const FILE_DISPOSITION_DELETE: u32 = 0x0000_0001;
/// `FILE_DISPOSITION_POSIX_SEMANTICS`: the name leaves its folder when the
/// deleting handle closes, whatever other handles remain open.
/// `FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE` (0x10) is never used: a
/// read-only file or folder refuses its deletion, as the check predicts.
pub(crate) const FILE_DISPOSITION_POSIX_SEMANTICS: u32 = 0x0000_0002;
/// `FileFsDeviceInformation` of `NtQueryVolumeInformationFile`: the type
/// and the characteristics of the device that holds an object.
pub(crate) const FILE_FS_DEVICE_INFORMATION: i32 = 4;
/// `FileFsAttributeInformation`: the attributes of the file system of a
/// volume, then its name.
pub(crate) const FILE_FS_ATTRIBUTE_INFORMATION: i32 = 5;
/// `FILE_SUPPORTS_POSIX_UNLINK_RENAME`, an attribute of a file system that
/// knows the POSIX disposition (NTFS, `ReFS`; not FAT nor exFAT). Over a
/// network share the redirector refuses the POSIX disposition whatever the
/// server's file system (verified on Windows 11 through `\\localhost\C$`:
/// `STATUS_INVALID_PARAMETER`), and reports the attributes without it.
pub(crate) const FILE_SUPPORTS_POSIX_UNLINK_RENAME: u32 = 0x0000_0400;
/// `FILE_REMOTE_DEVICE`, a characteristic of the device of every network
/// share (verified on Windows 11 for SMB through `\\localhost\C$` and for
/// the Parallels share `\\Mac\Home`, whose redirector answers neither
/// `FileRemoteProtocolInfo` nor the identifier classes).
pub(crate) const FILE_REMOTE_DEVICE: u32 = 0x0000_0010;

// --- Sizes ------------------------------------------------------------------------

/// The size of each buffer of a listing, and of the buffer of the streams:
/// 64 KiB, the most some network redirectors accept in one call.
pub(crate) const LISTING_SIZE: usize = 64 * 1024;
/// The size of a `FILE_ATTRIBUTE_TAG_INFO`.
pub(crate) const ATTRIBUTE_TAG_SIZE: usize = 8;
/// The size of a `FILE_BASIC_INFO`: four 64-bit times and the 32-bit
/// attributes, padded to eight bytes.
pub(crate) const BASIC_INFO_SIZE: usize = 40;
/// The size of a `FILE_ID_INFO`.
pub(crate) const ID_INFO_SIZE: usize = 24;
/// The size of a `FILE_STANDARD_INFO`.
pub(crate) const STANDARD_INFO_SIZE: usize = 24;
/// The size of a `BY_HANDLE_FILE_INFORMATION`.
pub(crate) const BY_HANDLE_SIZE: usize = 52;
/// The size of a `FILE_FS_DEVICE_INFORMATION`.
pub(crate) const DEVICE_INFO_SIZE: usize = 8;
/// The size of the buffer of a `FILE_FS_ATTRIBUTE_INFORMATION`: its fixed
/// part (12 bytes) and the name of the file system, which is a few
/// characters ("NTFS", "exFAT"); a buffer too small for the name would make
/// the call fail (`STATUS_BUFFER_OVERFLOW`, a warning that counts as a
/// failure), so it is far larger than any name.
pub(crate) const VOLUME_ATTRIBUTES_SIZE: usize = 512;
/// Where the name begins in a `FILE_ID_BOTH_DIR_INFO` (after the short name
/// and the 64-bit file identifier).
const ID_BOTH_NAME_OFFSET: usize = 104;
/// Where the 64-bit file identifier (`FileId`) lies in a
/// `FILE_ID_BOTH_DIR_INFO`: the same number as the file index of
/// `GetFileInformationByHandle`.
const ID_BOTH_FILE_ID_OFFSET: usize = 96;
/// Where the name begins in a `FILE_FULL_DIR_INFO`.
const FULL_NAME_OFFSET: usize = 68;
/// Where the length of the name, in bytes, lies in both directory classes.
const DIRECTORY_NAME_LENGTH_OFFSET: usize = 60;
/// Where the length of the name lies in a `FILE_STREAM_INFO`...
const STREAM_NAME_LENGTH_OFFSET: usize = 4;
/// ...and where the name begins.
const STREAM_NAME_OFFSET: usize = 24;
/// The shape of the entries of one family of listing classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shape {
    /// Where the name lies in each entry.
    name_offset: usize,
    /// Where the 64-bit file identifier lies, for the classes that give
    /// one.
    id_offset: Option<usize>,
}

/// The entries of a `FILE_ID_BOTH_DIR_INFO`, which identify themselves.
pub(crate) const ID_BOTH_SHAPE: Shape = Shape {
    name_offset: ID_BOTH_NAME_OFFSET,
    id_offset: Some(ID_BOTH_FILE_ID_OFFSET),
};
/// The entries of a `FILE_FULL_DIR_INFO`, which do not.
pub(crate) const FULL_SHAPE: Shape = Shape {
    name_offset: FULL_NAME_OFFSET,
    id_offset: None,
};
/// The classes of a listing, in the order they are tried: the class that
/// restarts the listing, the class that continues it, and the shape of
/// their entries.
const LISTING_CLASSES: [(i32, i32, Shape); 2] = [
    (
        FILE_ID_BOTH_DIRECTORY_RESTART_INFO,
        FILE_ID_BOTH_DIRECTORY_INFO,
        ID_BOTH_SHAPE,
    ),
    (
        FILE_FULL_DIRECTORY_RESTART_INFO,
        FILE_FULL_DIRECTORY_INFO,
        FULL_SHAPE,
    ),
];
/// The longest name, in UTF-16 units, that a `UNICODE_STRING` can count
/// (its length is a 16-bit count of bytes).
pub(crate) const MAX_NAME_UNITS: usize = 0x7FFF;
// The size in bytes of the longest name [`single_name`] accepts fits the
// 16-bit count of a `UNICODE_STRING`: so the count of every [`SingleName`]
// is its whole size, and no name can ever reach the system shortened.
const _: () = assert!(MAX_NAME_UNITS * 2 <= u16::MAX as usize);

// --- Opens refused because another program holds the object ------------------

/// How many further attempts an open that shares no deletion makes after
/// it was refused with a sharing or a lock violation (see [`retrying`]).
pub(crate) const HELD_OPEN_RETRIES: usize = 5;
/// How long an open that shares no deletion waits before each further
/// attempt (see [`retrying`]): with [`HELD_OPEN_RETRIES`], about 100
/// milliseconds in all.
pub(crate) const HELD_OPEN_PAUSE: Duration = Duration::from_millis(20);

// --- Error codes (winerror.h) and statuses (ntstatus.h) -------------------------

/// `ERROR_INVALID_FUNCTION`.
pub(crate) const ERROR_INVALID_FUNCTION: u32 = 1;
/// `ERROR_FILE_NOT_FOUND`.
pub(crate) const ERROR_FILE_NOT_FOUND: u32 = 2;
/// `ERROR_ACCESS_DENIED`: the access control lists deny the access asked
/// for (or the folder withholds `FILE_DELETE_CHILD`).
pub(crate) const ERROR_ACCESS_DENIED: u32 = 5;
/// `ERROR_NO_MORE_FILES`: the end of a listing.
pub(crate) const ERROR_NO_MORE_FILES: u32 = 18;
/// `ERROR_WRITE_PROTECT`: the medium is write-protected
/// (`STATUS_MEDIA_WRITE_PROTECTED`).
pub(crate) const ERROR_WRITE_PROTECT: u32 = 19;
/// `ERROR_NETWORK_ACCESS_DENIED`: a network share denies the access
/// (`STATUS_NETWORK_ACCESS_DENIED`).
pub(crate) const ERROR_NETWORK_ACCESS_DENIED: u32 = 65;
/// `ERROR_SHARING_VIOLATION`: another handle's sharing forbids the open.
pub(crate) const ERROR_SHARING_VIOLATION: u32 = 32;
/// `ERROR_LOCK_VIOLATION`: another process has locked a part of the file.
pub(crate) const ERROR_LOCK_VIOLATION: u32 = 33;
/// `ERROR_HANDLE_EOF`: what `FileStreamInfo` reports for an object with no
/// stream at all (a directory without named streams).
pub(crate) const ERROR_HANDLE_EOF: u32 = 38;
/// `ERROR_OPERATION_ABORTED`: a synchronous call that `CancelSynchronousIo`
/// ended (a reading that waited on another program's opportunistic lock).
pub(crate) const ERROR_OPERATION_ABORTED: u32 = 995;
/// `ERROR_NOT_SUPPORTED`.
pub(crate) const ERROR_NOT_SUPPORTED: u32 = 50;
/// `ERROR_INVALID_PARAMETER`.
pub(crate) const ERROR_INVALID_PARAMETER: u32 = 87;
/// `ERROR_INVALID_LEVEL`.
pub(crate) const ERROR_INVALID_LEVEL: u32 = 124;
/// `ERROR_MORE_DATA`: the answer did not fit the buffer.
pub(crate) const ERROR_MORE_DATA: u32 = 234;
/// `STATUS_DELETE_PENDING`: the object is marked for deletion and waits for
/// its last handle to close.
pub(crate) const STATUS_DELETE_PENDING: u32 = 0xC000_0056;
/// `STATUS_FILE_IS_A_DIRECTORY`: a non-directory open met a directory.
pub(crate) const STATUS_FILE_IS_A_DIRECTORY: u32 = 0xC000_00BA;
/// `STATUS_FILE_DELETED`: the object was deleted while it was open.
pub(crate) const STATUS_FILE_DELETED: u32 = 0xC000_0123;
/// `STATUS_CANCELLED`: the call was cancelled (`CancelSynchronousIo`)
/// while it waited, here on another program's opportunistic lock.
pub(crate) const STATUS_CANCELLED: u32 = 0xC000_0120;
/// `STATUS_CANNOT_DELETE`: the object cannot be deleted: it is read-only,
/// or a running program has it mapped as an image (an executable or a
/// library that it runs). Its Windows error code is `ERROR_ACCESS_DENIED`,
/// which would hide both.
pub(crate) const STATUS_CANNOT_DELETE: u32 = 0xC000_0121;

/// The codes with which a file system says that it does not know an
/// information class or a flag: the cue to fall back to an older one, and
/// never given for a refusal (access denied, a sharing violation).
const UNSUPPORTED: [u32; 4] = [
    ERROR_INVALID_FUNCTION,
    ERROR_NOT_SUPPORTED,
    ERROR_INVALID_PARAMETER,
    ERROR_INVALID_LEVEL,
];

// --- Failures ---------------------------------------------------------------------

/// A system call that failed, as the system reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Failure {
    /// The Windows error code: `GetLastError` after a Win32 call, or what
    /// `RtlNtStatusToDosError` makes of the status of a native call.
    pub(crate) code: u32,
    /// The `NTSTATUS` of a native call (as its unsigned bits), or `None`
    /// after a Win32 call.
    pub(crate) status: Option<u32>,
}

impl Failure {
    /// The failure of a Win32 call, which reported `code`.
    pub(crate) const fn win32(code: u32) -> Self {
        Self { code, status: None }
    }

    /// The failure of a native call, which reported `status`, whose
    /// Windows error code is `code`.
    pub(crate) const fn native(status: i32, code: u32) -> Self {
        Self {
            code,
            status: Some(status.cast_unsigned()),
        }
    }

    /// Whether the file system does not know the class or the flag asked
    /// for (see [`UNSUPPORTED`]).
    pub(crate) fn unsupported(self) -> bool {
        UNSUPPORTED.contains(&self.code)
    }

    /// Whether another program holds the object open in a way that forbids
    /// the access asked for: a sharing violation, or a lock violation
    /// (`STATUS_FILE_LOCK_CONFLICT`, `STATUS_LOCK_NOT_GRANTED`).
    pub(crate) const fn held_open(self) -> bool {
        self.code == ERROR_SHARING_VIOLATION || self.code == ERROR_LOCK_VIOLATION
    }

    /// The error that the walk is told of.
    ///
    /// Three statuses keep a meaning that their Windows error code
    /// (`ERROR_ACCESS_DENIED`) would lose: an object that someone else has
    /// deleted while it was open has gone (`NotFound`, which the walk skips
    /// and never counts as removed by this removal; finding PC1 of the
    /// review of the Windows engines); an object that someone else has
    /// marked for deletion, and still holds open, has gone too, but says so
    /// ([`being_deleted`]: the check refuses it, since its folder cannot go
    /// while it stays; finding TP2 of the final review); a directory met by
    /// an open that excludes directories is `IsADirectory`, as the POSIX
    /// `unlinkat` reports `EISDIR`. Every other failure keeps its Windows
    /// error code, which the standard library turns into the right kind
    /// (`ERROR_ACCESS_DENIED` is `PermissionDenied`, `ERROR_DIR_NOT_EMPTY`
    /// `DirectoryNotEmpty`) and from which the check foresees its refusals
    /// (see [`foreseen`]).
    pub(crate) fn into_error(self) -> io::Error {
        match self.status {
            Some(STATUS_DELETE_PENDING) => being_deleted(),
            Some(STATUS_FILE_DELETED) => io::Error::new(io::ErrorKind::NotFound, DELETED),
            Some(STATUS_FILE_IS_A_DIRECTORY) => {
                io::Error::new(io::ErrorKind::IsADirectory, "it is a directory")
            }
            // Every Windows error code fits in an i32; none ever reaches
            // the fallback.
            _ => io::Error::from_raw_os_error(i32::try_from(self.code).unwrap_or(i32::MAX)),
        }
    }
}

/// The words of an object that another program deleted while it was open
/// (`STATUS_FILE_DELETED`; the same words as the Python package's).
pub(crate) const DELETED: &str = "it has been deleted by another program";

/// Whether `error` is a sharing violation or a lock violation: another
/// program holds the object open in a way that forbids the access asked
/// for.
pub(crate) fn in_use(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(code) if u32::try_from(code).is_ok_and(|code| code == ERROR_SHARING_VIOLATION || code == ERROR_LOCK_VIOLATION))
}

/// The refusal that the Windows error `code` of a failed open foretells, if
/// it foretells one: the one list of the codes on which the check refuses
/// (the check only opens: it never asks the system to delete, nor to mark,
/// anything), the same in the Python package
/// (`_FORESEEN`), decided on the Windows code itself and never on what a
/// language makes of it (finding TP4 of the final review: the two
/// libraries read the same codes differently through `ErrorKind` and
/// `errno`).
///
/// | Code                          | Reason              | Kind                 |
/// |-------------------------------|---------------------|----------------------|
/// | `ERROR_ACCESS_DENIED`         | [`DENIED`]          | `PermissionDenied`   |
/// | `ERROR_WRITE_PROTECT`         | [`WRITE_PROTECTED`] | `ReadOnlyFilesystem` |
/// | `ERROR_NETWORK_ACCESS_DENIED` | [`SHARE_DENIED`]    | `PermissionDenied`   |
/// | `ERROR_SHARING_VIOLATION`     | [`IN_USE`]          | `ResourceBusy`       |
/// | `ERROR_LOCK_VIOLATION`        | [`IN_USE`]          | `ResourceBusy`       |
///
/// Every other code is a failure that says nothing about whether the
/// deletion would be refused (the entry has gone, the device is not ready,
/// a name the system rejects): no refusal is foreseen, and the removal
/// meets whatever it then meets.
pub(crate) const fn foreseen(code: u32) -> Option<Refusal> {
    let (kind, reason) = match code {
        ERROR_ACCESS_DENIED => (io::ErrorKind::PermissionDenied, DENIED),
        ERROR_WRITE_PROTECT => (io::ErrorKind::ReadOnlyFilesystem, WRITE_PROTECTED),
        ERROR_NETWORK_ACCESS_DENIED => (io::ErrorKind::PermissionDenied, SHARE_DENIED),
        ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION => (io::ErrorKind::ResourceBusy, IN_USE),
        _ => return None,
    };
    Some(Refusal { kind, reason })
}

/// The answer of `check_deletable` from a failure of its open, which asks
/// for exactly the deletion's access and sharing (`failed`).
///
/// A refusal that the error already carries (an entry that another program
/// is deleting, [`being_deleted`]) stands; a Windows code that foretells
/// one ([`foreseen`]: a denial, a write-protected medium, a read-only share,
/// another program's handle, which a console holds on its current folder
/// for as long as it runs; findings RA7 and RS2 of the review of the
/// Windows engines) becomes that refusal. Anything else (the entry has
/// gone, a name the system rejects, a failure that foretells nothing) is no
/// refusal that can be predicted.
pub(crate) fn deletion_check(failed: io::Error) -> io::Result<()> {
    if refusal(&failed).is_some() {
        return Err(failed);
    }
    match failed
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok())
        .and_then(foreseen)
    {
        Some(found) => Err(refused(found.kind, found.reason)),
        None => Ok(()),
    }
}

/// The result of an open of a folder that the walk will hold, or of a file
/// that a deletion judged by its age or contents opens ([`SHARE_READ`]):
/// a sharing or lock violation is the refusal [`IN_USE`], anything else is
/// as it came.
///
/// Every folder the walk holds is opened sharing reading and writing but
/// not deletion, which pins it where it is (see [`SHARE_KEEP`]), and asking
/// to list it. Such an open fails with a sharing violation where another
/// program already holds the folder with the right to delete it, whether
/// or not that program shares its deletion, or without sharing its reading
/// (findings RW-7 and PW6 of the final review: a holder that shares
/// everything but holds the right to delete is refused too): a refusal that
/// another program's handle causes, as `check_deletable` predicts it for an
/// entry, which the walk reports with the same reason.
pub(crate) fn pinned<T>(opened: io::Result<T>) -> io::Result<T> {
    opened.map_err(|error| {
        if in_use(&error) {
            refused(io::ErrorKind::ResourceBusy, IN_USE)
        } else {
            error
        }
    })
}

/// The open options of an open with the sharing `share`: `options`, with
/// [`FILE_COMPLETE_IF_OPLOCKED`] wherever the sharing leaves out deletion
/// (the check's open and the deletion's own, and every open that holds a
/// folder): those opens conflict with another program's handle that holds
/// the right to delete, or that shares no deletion, and such a conflict
/// breaks that program's handle oplock and waits for it, for as long as it
/// pleases, unless the open completes at once (finding PW2 of the final
/// review: the pinning opens waited so). An open that shares everything,
/// for attributes alone, conflicts with no handle and breaks no oplock that
/// it could wait for (measured: it never waits), and is left as it is.
pub(crate) const fn open_options(share: u32, options: u32) -> u32 {
    if share & FILE_SHARE_DELETE == 0 {
        options | FILE_COMPLETE_IF_OPLOCKED
    } else {
        options
    }
}

/// The open options of an open that reads a file's content (a `._NAME`
/// read off macOS: see `Backend::read_at`): `options`, with
/// [`FILE_COMPLETE_IF_OPLOCKED`] although it shares everything. An open
/// for attributes alone breaks no oplock that it could wait for, but an
/// open for the data does (another program's batch or filter oplock), and
/// without the flag it would wait for that program to let go for as long
/// as it pleased (the owner's decision of 1st December 2026: no wait on
/// another program is unbounded). With it, the open completes at once, or
/// fails at once with a sharing violation, which [`retrying`] tries again,
/// as for every open that completes so; the reading that follows is made
/// through a [`Waiter`] and cancelled within the limits of a deletion.
pub(crate) const fn reading_options(options: u32) -> u32 {
    options | FILE_COMPLETE_IF_OPLOCKED
}

/// Opens through `open`, which asks the system once, retrying an open that
/// completes at once on an oplock (its open options `options` hold
/// [`FILE_COMPLETE_IF_OPLOCKED`]: see [`open_options`] and
/// [`reading_options`]) as long as another program holds the object: after
/// a sharing or a lock violation, up to [`HELD_OPEN_RETRIES`] further
/// attempts, each after `pause` has waited [`HELD_OPEN_PAUSE`] (about 100
/// milliseconds in all), after which the refusal stands. Any other outcome,
/// and every outcome of an open that would wait on an oplock (an open for
/// attributes alone, which never does), is returned at once.
///
/// Why: with [`FILE_COMPLETE_IF_OPLOCKED`], an open that breaks the
/// opportunistic lock of a program that shares no deletion fails at once
/// with a sharing violation, even when that program would close its handle
/// a fraction of a millisecond after the break (the search indexer steps
/// aside exactly so), where the plain open would have waited for it and
/// succeeded. A short retry gives such a program the time to step aside,
/// while a program that keeps its handle is refused within about 100
/// milliseconds, never stalling a removal for as long as it likes. `pause`
/// is the thread's sleep, a parameter so that the tests do not sleep.
pub(crate) fn retrying<T>(
    options: u32,
    mut open: impl FnMut() -> Result<T, Failure>,
    mut pause: impl FnMut(Duration),
) -> Result<T, Failure> {
    let retries = if options & FILE_COMPLETE_IF_OPLOCKED == 0 {
        0
    } else {
        HELD_OPEN_RETRIES
    };
    let mut attempt = 0;
    loop {
        match open() {
            Err(failure) if failure.held_open() && attempt < retries => {
                pause(HELD_OPEN_PAUSE);
                attempt += 1;
            }
            outcome => return outcome,
        }
    }
}

// --- Names ------------------------------------------------------------------------

/// A name that [`single_name`] has checked: one name, which an open relative
/// to a directory resolves inside that directory and nowhere else, with its
/// size in bytes, as the 16-bit length of a `UNICODE_STRING` counts it.
///
/// Only `single_name` makes one (its fields are private to this module), so
/// a name that the system's count could not hold can never reach the
/// system: the open is given exactly the size of the name, computed once,
/// never a shortened one that would open another, shorter name (the
/// assertion beside [`MAX_NAME_UNITS`] proves that the longest name it
/// accepts fits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SingleName<'a> {
    /// The UTF-16 units of the name, exactly.
    units: &'a [u16],
    /// The size of the name in bytes: twice the number of its units.
    bytes: u16,
}

impl<'a> SingleName<'a> {
    /// The UTF-16 units of the name, exactly as they were checked.
    pub(crate) const fn units(self) -> &'a [u16] {
        self.units
    }

    /// The size of the name in bytes, which the `Length` and the
    /// `MaximumLength` of a `UNICODE_STRING` count.
    pub(crate) const fn bytes(self) -> u16 {
        self.bytes
    }
}

/// Checks that `name` (UTF-16 units, exactly as the listing returned them,
/// unpaired surrogates included) is a single name that an open relative to
/// a directory resolves inside that directory and nowhere else, and returns
/// it with its size (see [`SingleName`]).
///
/// Refused, as invalid input: the empty name, `.` and `..`, any name holding
/// a separator (`\` or `/`), a colon (which would name a data stream of
/// another entry) or a NUL character, and a name too long to be counted in a
/// `UNICODE_STRING` (more than [`MAX_NAME_UNITS`] units). The names a
/// directory's own listing returns never hold any of these. Device names of
/// DOS (`CON`, `aux.temp`) are ordinary names here: an open relative to a
/// directory handle knows no DOS devices.
pub(crate) fn single_name(name: &[u16]) -> io::Result<SingleName<'_>> {
    /// The UTF-16 code of `.`.
    const DOT: u16 = 0x2E;
    /// The UTF-16 codes that may not appear in a single component: NUL, `\`,
    /// `/` and `:`.
    const FORBIDDEN: [u16; 4] = [0, 0x5C, 0x2F, 0x3A];
    // The size in bytes, computed once, from a length that is first held
    // to MAX_NAME_UNITS: nothing for a longer name, so no size is ever
    // shortened to fit (the assertion beside MAX_NAME_UNITS shows that the
    // doubling of a length so held cannot overflow either).
    let bytes = u16::try_from(name.len())
        .ok()
        .filter(|units| usize::from(*units) <= MAX_NAME_UNITS)
        .and_then(|units| units.checked_mul(2));
    match bytes {
        Some(bytes)
            if !name.is_empty()
                && !matches!(name, [DOT] | [DOT, DOT])
                && !name.iter().any(|unit| FORBIDDEN.contains(unit)) =>
        {
            Ok(SingleName { units: name, bytes })
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a single name: it is empty, \".\" or \"..\", or it holds a separator, a colon or a NUL character, or it is too long",
        )),
    }
}

// --- Structures ---------------------------------------------------------------------

/// What a fixed structure that the system returned describes, in the error
/// for one that cannot be read: the system fills each of them whole, so
/// none ever comes back short, and the error is never seen in practice.
const INFORMATION: &str = "information";
/// What a directory listing is, in the error for one that cannot be read
/// (the same words as the Python package's).
const LISTING: &str = "a directory listing";
/// What a list of streams is, in the error for one that cannot be read (the
/// same words as the Python package's).
const STREAMS: &str = "a list of streams";

/// The error for an answer of the system that cannot be read (`what` it
/// describes: see [`INFORMATION`], [`LISTING`] and [`STREAMS`]): a
/// structure or a chain of entries that runs past the bytes returned.
fn malformed(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("the system returned {what} that cannot be read"),
    )
}

/// The `N` bytes of `raw` at `offset`, or None where they run past its end.
fn bytes_at<const N: usize>(raw: &[u8], offset: usize) -> Option<[u8; N]> {
    raw.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

/// The little-endian `u32` of `raw` (an answer describing `what`) at
/// `offset`.
fn u32_at(raw: &[u8], offset: usize, what: &str) -> io::Result<u32> {
    bytes_at(raw, offset)
        .map(u32::from_le_bytes)
        .ok_or_else(|| malformed(what))
}

/// The little-endian `u64` of `raw` (an answer describing `what`) at
/// `offset`.
fn u64_at(raw: &[u8], offset: usize, what: &str) -> io::Result<u64> {
    bytes_at(raw, offset)
        .map(u64::from_le_bytes)
        .ok_or_else(|| malformed(what))
}

/// The little-endian `u128` of `raw` (a fixed structure) at `offset`.
fn u128_at(raw: &[u8], offset: usize) -> io::Result<u128> {
    bytes_at(raw, offset)
        .map(u128::from_le_bytes)
        .ok_or_else(|| malformed(INFORMATION))
}

/// The attributes and the reparse tag of a `FILE_ATTRIBUTE_TAG_INFO`.
pub(crate) fn attribute_tag(raw: &[u8]) -> io::Result<(u32, u32)> {
    Ok((u32_at(raw, 0, INFORMATION)?, u32_at(raw, 4, INFORMATION)?))
}

/// The number of 100-nanosecond intervals of a `FILETIME` between 1st
/// January 1601, its epoch, and 1st January 1970, the Unix epoch.
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

/// The time that a `FILETIME` value names (100-nanosecond intervals since
/// 1st January 1601), or `None` for 0, which a file system that does not
/// keep a time reports (FAT keeps no change time), and for a negative value
/// or one that cannot be represented.
pub(crate) fn file_time(value: i64) -> Option<SystemTime> {
    let intervals = u64::try_from(value)
        .ok()
        .filter(|&intervals| intervals != 0)?;
    let since_1601 = Duration::from_nanos(intervals).checked_mul(100)?;
    let epoch_gap = Duration::from_nanos(FILETIME_UNIX_EPOCH).checked_mul(100)?;
    match since_1601.checked_sub(epoch_gap) {
        Some(after) => UNIX_EPOCH.checked_add(after),
        None => UNIX_EPOCH.checked_sub(epoch_gap.checked_sub(since_1601)?),
    }
}

/// The newest of the creation, last write and change times of a
/// `FILE_BASIC_INFO` (at offsets 0, 16 and 24; the last access time, at 8,
/// is never looked at: see `crate::age`), the time from which a file's age
/// is reckoned; `None` if the file system keeps none of them.
pub(crate) fn basic_newest(raw: &[u8]) -> io::Result<Option<SystemTime>> {
    let time = |offset| -> io::Result<Option<SystemTime>> {
        let value = u64_at(raw, offset, INFORMATION)?;
        Ok(file_time(i64::from_le_bytes(value.to_le_bytes())))
    };
    Ok(crate::age::newest([time(0)?, time(16)?, time(24)?]))
}

/// The last write time of a `FILE_BASIC_INFO` (at offset 16), from which a
/// file's age is reckoned (the owner's decision 15 of 2nd December 2026:
/// see `crate::age`); `None` if the file system keeps none.
pub(crate) fn basic_modified(raw: &[u8]) -> io::Result<Option<SystemTime>> {
    let value = u64_at(raw, 16, INFORMATION)?;
    Ok(file_time(i64::from_le_bytes(value.to_le_bytes())))
}

/// Checks that a file opened for its deletion, whose judgement rested on
/// its age or its contents, has not changed since the walk examined it: its
/// newest time, read through the deleting handle, must still be `newest`.
/// Another time means that the file was written to, or otherwise changed,
/// in between: it is young again, and stays ([`CHANGED`]); and so does a
/// file of which either reading knows no time, which nothing can show
/// unchanged ([`UNTIMED`]; review finding F7: it fails closed).
pub(crate) fn unchanged(examined: &Examined, newest: Option<SystemTime>) -> io::Result<()> {
    if newest.is_none() || examined.newest.is_none() {
        return Err(io::Error::other(UNTIMED));
    }
    if examined.newest != newest {
        return Err(io::Error::other(CHANGED));
    }
    Ok(())
}

/// The identity in a `FILE_ID_INFO`: the 64-bit volume serial number and
/// the 128-bit file identifier.
pub(crate) fn id_info(raw: &[u8]) -> io::Result<(u64, u128)> {
    Ok((u64_at(raw, 0, INFORMATION)?, u128_at(raw, 8)?))
}

/// The identity in a `BY_HANDLE_FILE_INFORMATION`: the 32-bit volume serial
/// number (at offset 28) and the 64-bit file index (high part at 44, low
/// part at 48), widened.
pub(crate) fn by_handle(raw: &[u8]) -> io::Result<(u64, u128)> {
    let serial = u32_at(raw, 28, INFORMATION)?;
    let index =
        (u64::from(u32_at(raw, 44, INFORMATION)?) << 32) | u64::from(u32_at(raw, 48, INFORMATION)?);
    Ok((u64::from(serial), u128::from(index)))
}

/// Whether a `FILE_STANDARD_INFO` says that the object is going: its
/// deletion pending (the `DeletePending` byte at offset 20), or no name
/// left (`NumberOfLinks`, at offset 16, is 0: an object deleted while a
/// handle keeps it). NTFS reports both while a deletion is pending (measured
/// on Windows 11); the Python package reads both alike (finding TP11 of the
/// final review).
pub(crate) fn delete_pending(raw: &[u8]) -> io::Result<bool> {
    let links = u32_at(raw, 16, INFORMATION)?;
    let [pending] = bytes_at::<1>(raw, 20).ok_or_else(|| malformed(INFORMATION))?;
    Ok(pending != 0 || links == 0)
}

/// The names of a chain of entries (an answer describing `what`), each
/// with the offset of its entry: each entry holds the offset of the next (0
/// ending the chain) at its start, the length of its name in bytes at
/// `length_offset`, and the name, UTF-16, at `name_offset`. Each name is
/// kept as its UTF-16 units, exactly (an unpaired surrogate stays as it is,
/// so that the name opens the same entry again). An empty buffer holds no
/// entry; a chain or a name that runs past the buffer, or a name of an odd
/// number of bytes, is an error.
fn chain(
    raw: &[u8],
    length_offset: usize,
    name_offset: usize,
    what: &str,
) -> io::Result<Vec<(usize, Vec<u16>)>> {
    let mut names = Vec::new();
    if raw.is_empty() {
        return Ok(names);
    }
    let mut offset = 0_usize;
    loop {
        let following = u32_at(raw, offset, what)?;
        let length = widened(u32_at(raw, offset.saturating_add(length_offset), what)?);
        // An offset past the end of the address space saturates, and lies
        // past the end of any buffer: the name is then missing, an error,
        // never a wrap.
        let start = offset.saturating_add(name_offset);
        let bytes = start
            .checked_add(length)
            .and_then(|end| raw.get(start..end))
            .filter(|bytes| bytes.len() % 2 == 0)
            .ok_or_else(|| malformed(what))?;
        // The length is even (checked above), so the pairs cover the name.
        let name = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        names.push((offset, name));
        if following == 0 {
            return Ok(names);
        }
        // A next entry past the end of the address space saturates, and the
        // read of its head then fails: an error, never a wrap.
        offset = offset.saturating_add(widened(following));
    }
}

/// `value` as a `usize`: without loss on every target of 32 bits or more
/// (every Windows target); saturated elsewhere, where the bounds checks
/// that follow then fail, as for any length that runs past the buffer.
fn widened(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// An entry of a listing: its name, exactly, and the 64-bit file identifier
/// that the listing gave for it, where its class gives one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    /// The name, as UTF-16 units.
    pub(crate) name: Vec<u16>,
    /// The file identifier.
    pub(crate) id: Option<u64>,
}

/// The entries of one buffer of a listing whose entries have the shape
/// `shape`, without `.` and `..`.
pub(crate) fn directory_entries(raw: &[u8], shape: Shape) -> io::Result<Vec<Listed>> {
    /// The UTF-16 `.` and `..`, which every directory lists but which are
    /// no entries to judge.
    const SELF_AND_PARENT: [&[u16]; 2] = [&[0x2E], &[0x2E, 0x2E]];
    let mut entries = Vec::new();
    for (offset, name) in chain(
        raw,
        DIRECTORY_NAME_LENGTH_OFFSET,
        shape.name_offset,
        LISTING,
    )? {
        if SELF_AND_PARENT.contains(&name.as_slice()) {
            continue;
        }
        let id = match shape.id_offset {
            Some(at) => Some(u64_at(raw, offset.saturating_add(at), LISTING)?),
            None => None,
        };
        entries.push(Listed { name, id });
    }
    Ok(entries)
}

// --- Decisions ------------------------------------------------------------------

/// Lists a directory through `query`, which asks the system for the next
/// [`LISTING_SIZE`] bytes of a listing class of the directory's handle.
/// Returns the entries, and whether the listing identifies them (see
/// [`identified`]).
///
/// The class that restarts the listing is asked first, so that every call
/// lists the directory from its first entry, then the class that continues
/// it, until the system has no more entries. A file system that lacks the
/// `FileIdBothDirectory` classes is listed with the `FileFullDirectory`
/// ones, which give no identifiers. Never a path: the listing is that of the
/// very directory the handle holds, wherever it is and whatever its name
/// (findings RA1 and RA3 of the review of the Windows engines: a path
/// rebuilt from a handle loses a trailing dot, and on a network share its
/// prefix).
pub(crate) fn listing(
    mut query: impl FnMut(i32) -> Result<Vec<u8>, Failure>,
) -> io::Result<(Vec<Listed>, bool)> {
    for (restart, following, shape) in LISTING_CLASSES {
        let first = match query(restart) {
            Ok(raw) => raw,
            Err(failure) if failure.unsupported() => continue,
            // An empty directory without "." and ".." (the root of a FAT
            // volume): nothing at all to list.
            Err(failure)
                if failure.code == ERROR_NO_MORE_FILES || failure.code == ERROR_FILE_NOT_FOUND =>
            {
                return Ok(identified(Vec::new(), shape));
            }
            Err(failure) => return Err(failure.into_error()),
        };
        let mut entries = directory_entries(&first, shape)?;
        loop {
            match query(following) {
                Ok(more) => entries.extend(directory_entries(&more, shape)?),
                Err(failure) if failure.code == ERROR_NO_MORE_FILES => {
                    return Ok(identified(entries, shape));
                }
                Err(failure) => return Err(failure.into_error()),
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the file system offers no way to list a directory through its handle",
    ))
}

/// The entries of a listing whose class has the shape `shape`, with whether
/// the listing identifies them: whether its class gives file identifiers,
/// and every entry has one that is not 0.
///
/// MS-FSCC has a file system without 64-bit file identifiers report 0 for
/// each in the `FileIdBothDirectory` classes; a listing of zeros identifies
/// nothing, and on a network share the comparison of what a name opens
/// with it would then hold every name to the same 0, which the server's
/// own index might equal (finding TP3 of the final review; the Python
/// package refused such a listing already).
fn identified(entries: Vec<Listed>, shape: Shape) -> (Vec<Listed>, bool) {
    let identified = shape.id_offset.is_some() && entries.iter().all(|entry| entry.id != Some(0));
    (entries, identified)
}

/// The message of the refusal of a directory on a network share whose
/// listing gives no file identifiers (the same words as the Python
/// package's).
pub(crate) const UNIDENTIFIED: &str = "it lies on a network share that does not identify its entries, so what a name opens cannot be verified";

/// Whether an object lies on a network share, from the
/// `FILE_FS_DEVICE_INFORMATION` of its volume: a remote device.
///
/// On a share, an open relative to a directory handle is not bound to that
/// handle: the redirector sends the server the handle's path and the name,
/// and the server resolves them afresh, through any junction put on the way
/// since (finding C2 staged through `\\localhost\C$` succeeds). So on a
/// share every name opened is held to the identifier its directory's own
/// listing gave it (see [`listed_matches`]).
pub(crate) fn remote(raw: &[u8]) -> io::Result<bool> {
    Ok(u32_at(raw, 4, INFORMATION)? & FILE_REMOTE_DEVICE != 0)
}

/// Whether a deletion on a volume takes effect only once every handle to
/// the object has closed (the classic disposition), from whether the volume
/// is remote and from the answer to `FileFsAttributeInformation`
/// (`attributes`).
///
/// A network share refuses the POSIX disposition whatever its server's file
/// system (finding RW-2 of the final review); a local volume knows it if
/// its file system says `FILE_SUPPORTS_POSIX_UNLINK_RENAME` (NTFS and
/// `ReFS` do, FAT and exFAT do not). A volume that does not answer is taken
/// to be classic: on such a volume the check then also looks for programs
/// that hold a file open (see [`lingering`]), which costs one open per file
/// and refuses nothing that a POSIX volume would remove.
pub(crate) fn classic(remote: bool, attributes: Result<Vec<u8>, Failure>) -> bool {
    let posix = attributes
        .ok()
        .and_then(|raw| u32_at(&raw, 0, INFORMATION).ok())
        .is_some_and(|attributes| attributes & FILE_SUPPORTS_POSIX_UNLINK_RENAME != 0);
    remote || !posix
}

/// Refuses a directory on a network share (`remote`) whose listing did not
/// identify its entries (`identified`): nothing could then show that a name
/// opens the entry listed under it. The Parallels share `\\Mac\Home` is such
/// a share (it refuses the `FileIdBothDirectory` classes).
pub(crate) fn require_identified(remote: bool, identified: bool) -> io::Result<()> {
    if remote && !identified {
        Err(io::Error::other(UNIDENTIFIED))
    } else {
        Ok(())
    }
}

/// The identifiers that a directory keeps from its latest listing
/// (`entries`), by name: on a network share (`remote`), every identified
/// entry; elsewhere none, since the kernel binds a relative open to its
/// directory's handle there, and nothing need be compared.
pub(crate) fn identifiers(remote: bool, entries: &[Listed]) -> HashMap<Vec<u16>, u64> {
    if !remote {
        return HashMap::new();
    }
    entries
        .iter()
        .filter_map(|entry| entry.id.map(|id| (entry.name.clone(), id)))
        .collect()
}

/// Holds an entry opened by name to the identifier its directory's latest
/// listing gave that name (`listed`, kept for directories on network shares
/// only): `opened` reads the 64-bit file index of what the open reached. A
/// name that no listing identified (the target, a companion's file, or any
/// name on a local volume, where the kernel binds a relative open to its
/// directory's handle) is not held to anything here; the walk's own
/// comparisons of identities apply to it.
pub(crate) fn listed_matches(
    listed: Option<u64>,
    opened: impl FnOnce() -> io::Result<u128>,
) -> io::Result<()> {
    match listed {
        Some(id) if opened()? != u128::from(id) => Err(io::Error::other(MOVED)),
        _ => Ok(()),
    }
}

/// The path of an open object, from `ask`, which calls
/// `GetFinalPathNameByHandleW` with a buffer of the capacity given (in
/// UTF-16 units) and returns what the call returned and the buffer: the
/// length of the path when it fit, or the capacity it needs (its
/// terminating NUL included) when it did not. Asked again, a few times at
/// most, with the capacity needed; a path that keeps outgrowing its buffer,
/// or a failure, gives nothing.
pub(crate) fn final_path(
    mut ask: impl FnMut(usize) -> Result<(usize, Vec<u16>), Failure>,
) -> Option<Vec<u16>> {
    let mut capacity = 512;
    for _ in 0..4 {
        let (returned, mut buffer) = ask(capacity).ok()?;
        if returned < capacity {
            buffer.truncate(returned);
            return Some(buffer);
        }
        capacity = returned;
    }
    None
}

/// The path `final` (as `GetFinalPathNameByHandleW` gives it), without its
/// verbatim prefix only: `\\?\C:\x` is `C:\x`, and `\\?\UNC\server\share\x`
/// is `\\server\share\x`. Nothing else of it is changed.
pub(crate) fn without_verbatim(path: &[u16]) -> Vec<u16> {
    /// `\\?\UNC\`, in UTF-16.
    const VERBATIM_UNC: [u16; 8] = [0x5C, 0x5C, 0x3F, 0x5C, 0x55, 0x4E, 0x43, 0x5C];
    /// `\\?\`, in UTF-16.
    const VERBATIM: [u16; 4] = [0x5C, 0x5C, 0x3F, 0x5C];
    if let Some(rest) = path.strip_prefix(VERBATIM_UNC.as_slice()) {
        let mut unc = vec![0x5C, 0x5C];
        unc.extend_from_slice(rest);
        unc
    } else {
        path.strip_prefix(VERBATIM.as_slice())
            .unwrap_or(path)
            .to_vec()
    }
}

/// The identity of an object, from the answer to `FileIdInfo` (`id`), or,
/// where the file system does not know that class, from `classic`, which
/// asks `GetFileInformationByHandle`.
///
/// `FileIdInfo` gives the 64-bit volume serial number and the 128-bit file
/// identifier that `ReFS` needs (its 64-bit index need not be unique); the
/// classic answer gives the 32-bit serial number and the 64-bit index. One
/// file system always answers the same way, so identities compared with
/// each other come from the same class.
pub(crate) fn identity(
    id: Result<Vec<u8>, Failure>,
    classic: impl FnOnce() -> Result<Vec<u8>, Failure>,
) -> io::Result<(u64, u128)> {
    match id {
        Ok(raw) => id_info(&raw),
        Err(failure) if failure.unsupported() => {
            by_handle(&classic().map_err(Failure::into_error)?)
        }
        Err(failure) => Err(failure.into_error()),
    }
}

/// Whether an object carries named data streams, from the answer to
/// `FileStreamInfo`.
///
/// Every stream but the unnamed data stream of a file (`::$DATA`) is named.
/// A directory without any stream answers `ERROR_HANDLE_EOF`; an answer too
/// large for the buffer holds hundreds of streams, so named ones; a file
/// system that does not know the class has no streams.
pub(crate) fn named_streams(answer: Result<Vec<u8>, Failure>) -> io::Result<bool> {
    /// The name of the unnamed data stream, `::$DATA`, in UTF-16.
    const UNNAMED: [u16; 7] = [0x3A, 0x3A, 0x24, 0x44, 0x41, 0x54, 0x41];
    match answer {
        Ok(raw) => Ok(
            chain(&raw, STREAM_NAME_LENGTH_OFFSET, STREAM_NAME_OFFSET, STREAMS)?
                .iter()
                .any(|(_, name)| name.as_slice() != UNNAMED),
        ),
        Err(failure) if failure.code == ERROR_HANDLE_EOF || failure.unsupported() => Ok(false),
        Err(failure) if failure.code == ERROR_MORE_DATA => Ok(true),
        Err(failure) => Err(failure.into_error()),
    }
}

/// Refuses a directory about to be deleted that carries named data streams
/// (`named`), which would go with it: the walk refuses it first with its own
/// reason, so this is the deleting handle's own last look.
pub(crate) fn refuse_streams(named: bool) -> io::Result<()> {
    if named {
        Err(io::Error::other(
            "it carries named data streams, which are not entries and may hold data that is not junk",
        ))
    } else {
        Ok(())
    }
}

// --- Calls that may wait on another program ---------------------------------------

/// How long a call that may wait on another program is waited for, and how
/// it is then cancelled (see [`Waiter::run`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Limits {
    /// How long the call is waited for before it is cancelled for the first
    /// time.
    pub(crate) wait: Duration,
    /// How long the call is given to answer after each attempt to cancel it,
    /// before the next attempt.
    pub(crate) pause: Duration,
    /// How long, in all, the call may go on without answering in the pauses
    /// that follow its cancellations before it is abandoned to its thread.
    ///
    /// Only those pauses count, never the time spent inside a cancellation
    /// itself: over a network share `CancelSynchronousIo` does not return
    /// until the server has answered the call it cancels (measured through
    /// `\\localhost\C$`: 2.9, 4.0 and 20.0 seconds, the call then answering
    /// with its own outcome), so a clock started at the first cancellation
    /// would find the give-up long past when the cancellation returned, and
    /// abandon a call that had just answered, unless its thread had already
    /// handed the answer over (finding R2 of the focused review of 1st
    /// December 2026: a thread held up for 0.3 seconds by a loaded
    /// scheduler was enough). The pauses are timed as they really last (a
    /// timed wait may last longer than asked: on Windows, a tick of its
    /// clock at least), so a call is abandoned after at most `give_up /
    /// pause` cancellations that each returned, fewer where the pauses run
    /// long: a wait that cancelling does not end.
    pub(crate) give_up: Duration,
}

/// The limits of a removal on a local volume (findings RW-1, PW1 and PW2 of
/// the final review; the owner's decision of 1st December 2026): a call that
/// waits on another program's opportunistic lock is waited for about a
/// tenth of a second, then cancelled every hundredth of a second until it
/// answers, and abandoned only if a second of the pauses that follow its
/// cancellations (a hundred cancellations at most) does not end it (a wait
/// that the system cannot cancel, which no local file system at hand has
/// shown). The Python package's `_LIMITS`.
pub(crate) const LIMITS: Limits = Limits {
    wait: Duration::from_millis(100),
    pause: Duration::from_millis(10),
    give_up: Duration::from_secs(1),
};

/// The limits of a removal on a network share (finding R2 of the focused
/// review of 1st December 2026): every call there is a round trip to a
/// server, which a loaded server, or a slow network, can stretch far beyond
/// a tenth of a second (measured on a loaded Windows 11 guest through
/// `\\localhost\C$`: a disposition that nothing held answered after 0.114
/// seconds, and one cancelled at 0.1 seconds answered after 0.511 seconds,
/// having taken effect). Under the local limits such slowness was taken for
/// another program's opportunistic lock (a call cancelled before the server
/// had acted on it answers `STATUS_CANCELLED`, and the entry is then refused
/// as [`WAITED`] although nothing held it), or for a wait that could not be
/// cancelled ([`UNANSWERED`]). So on a network share a call is waited for
/// five seconds before it is first cancelled, then cancelled every tenth of
/// a second (each cancellation being itself a round trip), and abandoned
/// only if ten seconds of the pauses that follow its cancellations (a
/// hundred cancellations at most) do not end it. A holder that does not
/// let go, and whose wait the server cancels, is then refused after about
/// five seconds rather than a tenth; Windows' own server, though, answers a
/// cancellation only once a program of the server that holds the file has
/// let go, and the walk's thread waits inside the cancellation until then
/// (a limit of the system that the README states). The Python package's
/// `_REMOTE_LIMITS`.
pub(crate) const REMOTE_LIMITS: Limits = Limits {
    wait: Duration::from_secs(5),
    pause: Duration::from_millis(100),
    give_up: Duration::from_secs(10),
};

/// The limits of a call made on a volume that is remote or not (`remote`;
/// see [`LIMITS`] and [`REMOTE_LIMITS`]).
pub(crate) const fn limits(remote: bool) -> Limits {
    if remote { REMOTE_LIMITS } else { LIMITS }
}

/// What became of a call made through a [`Waiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Waited<T> {
    /// The call returned, with this answer: its own outcome, a cancellation
    /// included (`STATUS_CANCELLED`), which the caller reads like any other.
    Answered(T),
    /// The call did not answer although it was cancelled again and again
    /// (see [`Limits::give_up`]): it was left to its thread, which drops its
    /// answer (and everything the call held, the deleting handle's share
    /// included) whenever the call returns.
    Abandoned,
}

/// One call, made on a [`Waiter`]'s thread.
pub(crate) type Job<T> = Box<dyn FnOnce() -> T + Send>;

/// A thread that makes, one at a time, the calls that may wait on another
/// program, so that the walk's own thread never waits on one for more than
/// the [`Limits`] allow, and stays free to cancel it.
///
/// Why a thread: a call such as `NtSetInformationFile` that breaks another
/// program's opportunistic lock waits until that program acknowledges the
/// break, and a local break has no timeout, so a program that never
/// acknowledges would hold the removal for as long as it wished (findings
/// RW-1 and PW1 of the final review: a reader of one junk file, or a lister
/// of one junk folder, could stall a removal part-way, with junk already
/// gone). `CancelSynchronousIo` ends such a wait, but only another thread
/// can call it: so the call is made here, and the walk's thread waits for
/// its answer for [`Limits::wait`], then cancels it.
///
/// The removal's dispositions are made here, and the readings of a
/// companion's content (`._NAME` off macOS: the owner's decision 14 of 2nd
/// December 2026), each through a waiter of its own kind, since a reading
/// too can wait on another program's opportunistic lock. The check makes
/// no call that could change anything: it opens, reads and closes (the
/// owner's decision of 1st December 2026, which removed the mark for
/// deletion that the check used to make, and to clear, through a thread
/// like this one; see `windows.rs`); its readings, which change nothing,
/// are bounded so as well.
///
/// How the race between the call's own completion and its cancellation is
/// settled: the walk's thread keeps cancelling until the call answers, and
/// takes whatever it answers. A call that completed before a cancellation
/// reached it answers its own outcome, and a cancellation that reaches no
/// call (it came too early, or too late: the thread is then waiting on its
/// channel, which is no input or output that the system could cancel)
/// cancels nothing; one that reaches the call while it waits makes it
/// answer `STATUS_CANCELLED`. Since the walk's thread stops cancelling as
/// soon as it has the answer, and sends the next call only after that, no
/// cancellation can ever reach a later call. What a cancelled call did is
/// then read from the system, never assumed (see [`settled`]).
///
/// The thread lives until the waiter is dropped (the walk keeps one for the
/// dispositions, for the whole process; see `windows.rs`); a waiter whose
/// call it had to abandon is dropped at once, so that its thread, once the
/// call returns, finds nobody to answer and ends, dropping the answer.
pub(crate) struct Waiter<T> {
    /// Where the calls are sent to the thread.
    jobs: mpsc::Sender<Job<T>>,
    /// Where the thread sends their answers.
    answers: mpsc::Receiver<T>,
    /// The thread, which `cancel` is given to cancel what it waits on.
    thread: thread::JoinHandle<()>,
}

impl<T: Send + 'static> Waiter<T> {
    /// Starts the thread of a new waiter.
    pub(crate) fn start() -> io::Result<Self> {
        let (jobs, inbox) = mpsc::channel::<Job<T>>();
        let (outbox, answers) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("jetsam-waiter".to_owned())
            .spawn(move || {
                // One call at a time, until the waiter is dropped (no more
                // calls) or abandons a call (nobody to answer).
                for job in inbox {
                    if outbox.send(job()).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            jobs,
            answers,
            thread,
        })
    }

    /// Makes the call `job` on the waiter's thread and waits for its answer:
    /// for `limits.wait`, then, calling `cancel` with the thread before each
    /// further pause of `limits.pause`, until it answers, or until it has
    /// gone without answering through pauses that add up to
    /// `limits.give_up`, when it is abandoned (see [`Limits::give_up`]: the
    /// time spent inside `cancel` is not counted).
    ///
    /// `cancel` is `CancelSynchronousIo` on Windows; the tests pass their
    /// own, which stands for a wait that ends, or one that never does. A
    /// thread that has died (a call that panicked) answers nothing, and its
    /// call is abandoned at once.
    pub(crate) fn run(
        &self,
        job: Job<T>,
        limits: Limits,
        mut cancel: impl FnMut(&thread::JoinHandle<()>),
    ) -> Waited<T> {
        if self.jobs.send(job).is_err() {
            return Waited::Abandoned;
        }
        // The first wait, before any cancellation: most calls answer in it.
        let mut patience = limits.wait;
        // How long the call has gone without answering in the pauses that
        // followed its cancellations, as they really lasted (a timed wait
        // may last longer than asked), never the time inside them.
        let mut unanswered = Duration::ZERO;
        let mut cancelled = false;
        loop {
            let began = Instant::now();
            match self.answers.recv_timeout(patience) {
                Ok(answer) => return Waited::Answered(answer),
                Err(mpsc::RecvTimeoutError::Disconnected) => return Waited::Abandoned,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            if cancelled {
                unanswered = unanswered.saturating_add(began.elapsed());
            }
            if unanswered >= limits.give_up {
                return Waited::Abandoned;
            }
            cancel(&self.thread);
            cancelled = true;
            patience = limits.pause;
        }
    }
}

/// What the system answered to one reading of a registry value (see
/// [`pending_value`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reading {
    /// The value, its UTF-16 units in a buffer, and the size in bytes that
    /// the call wrote into it.
    Read(usize, Vec<u16>),
    /// The buffer was too small (`ERROR_MORE_DATA`): the size in bytes that
    /// the value needs, as the call reported it (`pcbData`).
    Needs(usize),
}

#[cfg(test)]
impl Reading {
    /// The size written and the buffer, where the value was read.
    pub(crate) fn read(self) -> Option<(usize, Vec<u16>)> {
        match self {
            Self::Read(written, units) => Some((written, units)),
            Self::Needs(_) => None,
        }
    }

    /// The size reported, where the buffer was too small.
    pub(crate) const fn needs(&self) -> Option<usize> {
        match self {
            Self::Needs(size) => Some(*size),
            Self::Read(..) => None,
        }
    }
}

/// The largest value of the list of reboot operations that is read, in
/// bytes (64 MiB): far beyond any list that Windows keeps (a few KiB). No
/// buffer larger than this is ever made for it, whatever size the system
/// reports (review 2, item 3: every capacity asked for is clamped to it); a
/// value that needs more cannot be read, which fails closed.
pub(crate) const PENDING_VALUE_CAP: usize = 64 * 1024 * 1024;

/// How many times a value is asked for before one that keeps growing as it
/// is read is given up (an error: the list cannot be read).
const PENDING_VALUE_ATTEMPTS: usize = 8;

/// One value of the list of reboot operations (see `crate::pending`), read
/// through `ask`, which asks the system once with a buffer of the size in
/// bytes it is given: `None` if the key or the value is absent
/// (`ERROR_FILE_NOT_FOUND`), which is an empty list; the value, its UTF-16
/// units, cut to the size written; a buffer too small asked again at the
/// size that the system reported (review finding R3), and again if the
/// value grew meanwhile, a few times; a size beyond [`PENDING_VALUE_CAP`],
/// a value that kept growing, and any other failure, an error, on which
/// the call's judgement fails closed (see `crate::pending`).
pub(crate) fn pending_value(
    mut ask: impl FnMut(usize) -> Result<Reading, Failure>,
) -> io::Result<Option<Vec<u16>>> {
    let mut capacity = 4096;
    for _ in 0..PENDING_VALUE_ATTEMPTS {
        match ask(capacity) {
            Ok(Reading::Read(written, mut units)) => {
                units.truncate(written / 2);
                return Ok(Some(units));
            }
            Ok(Reading::Needs(size)) if size > PENDING_VALUE_CAP => {
                return Err(io::Error::other(
                    "the list of reboot operations is too large to be read",
                ));
            }
            // The size reported, or, were it no larger than the buffer just
            // refused, twice that buffer, never beyond the cap: an attempt at
            // the cap that is refused again leaves the value unread once the
            // attempts run out.
            Ok(Reading::Needs(size)) => {
                capacity = if size > capacity {
                    size
                } else {
                    capacity.saturating_mul(2).min(PENDING_VALUE_CAP)
                };
            }
            Err(failure) if failure.code == ERROR_FILE_NOT_FOUND => return Ok(None),
            Err(failure) => return Err(failure.into_error()),
        }
    }
    Err(io::Error::other(
        "the list of reboot operations kept growing as it was read",
    ))
}

/// The list of reboot operations of the two values that the session
/// manager reads, in its order, `PendingFileRenameOperations` (`first`)
/// then `PendingFileRenameOperations2` (`second`), each as
/// [`pending_value`] read it (review finding R2): `None` if both are
/// absent; their multi-strings one after the other (a NUL between them)
/// otherwise; an error, which fails closed, if either could not be read.
pub(crate) fn merged(
    first: io::Result<Option<Vec<u16>>>,
    second: io::Result<Option<Vec<u16>>>,
) -> io::Result<Option<Vec<u16>>> {
    Ok(match (first?, second?) {
        (None, None) => None,
        (Some(value), None) | (None, Some(value)) => Some(value),
        (Some(mut value), Some(more)) => {
            value.push(0);
            value.extend(more);
            Some(value)
        }
    })
}

/// `ERROR_INSUFFICIENT_BUFFER`: a buffer too small for what `QueryDosDeviceW`
/// would write.
pub(crate) const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// The largest answer of `QueryDosDeviceW` that is read, in UTF-16 units (4
/// Mi units, 8 MiB): far beyond the names of any system's devices.
const DEVICE_ANSWER_CAP: usize = 4 * 1024 * 1024;

/// One answer of `QueryDosDeviceW` for the name `name` (every DOS device
/// name where `None`), through `ask`, which asks the system once with a
/// buffer of the capacity in UTF-16 units it is given and answers the units
/// it stored: asked again, twice as large, while the buffer is too small
/// (`ERROR_INSUFFICIENT_BUFFER`), up to [`DEVICE_ANSWER_CAP`]; the strings
/// of the answer, those that are not empty.
fn device_answer(
    ask: &mut impl FnMut(Option<&[u16]>, usize) -> Result<(usize, Vec<u16>), Failure>,
    name: Option<&[u16]>,
) -> io::Result<Vec<Vec<u16>>> {
    let mut capacity = 16 * 1024;
    loop {
        match ask(name, capacity) {
            Ok((stored, mut units)) => {
                units.truncate(stored);
                return Ok(units
                    .split(|&unit| unit == 0)
                    .filter(|part| !part.is_empty())
                    .map(<[u16]>::to_vec)
                    .collect());
            }
            Err(failure)
                if failure.code == ERROR_INSUFFICIENT_BUFFER && capacity < DEVICE_ANSWER_CAP =>
            {
                capacity = capacity.saturating_mul(2);
            }
            Err(failure) => return Err(failure.into_error()),
        }
    }
}

/// Whether the DOS device name `name` is a drive (`C:`).
pub(crate) fn is_drive(name: &[u16]) -> bool {
    matches!(name, [letter, colon] if u8::try_from(*letter).is_ok_and(|letter| letter.is_ascii_alphabetic()) && *colon == u16::from(b':'))
}

/// The map of the devices of the system to the drives and volume names by
/// which Win32 opens them (see `crate::pending::Devices`), through `ask`
/// (`QueryDosDeviceW`, see [`device_answer`]), by one rule in both languages
/// (review 2, item 1): every DOS device name is listed, and each drive
/// (`C:`, in the order of the letters), then each name of a volume
/// (`Volume{…}`, well formed or not, in their order), is asked for the
/// device it stands for: the first string of its answer, the one in force,
/// keyed by `crate::pending::device_key` (its trailing separators removed,
/// in upper case as NTFS compares names). Every name is kept, several to a
/// device where several stand for it: an entry through that device is
/// resolved to each, and a file is held if any of them names it. A name
/// that cannot be asked for (it went meanwhile) is left out. A listing
/// that cannot be had is an error, which fails closed.
pub(crate) fn device_map(
    mut ask: impl FnMut(Option<&[u16]>, usize) -> Result<(usize, Vec<u16>), Failure>,
) -> io::Result<crate::pending::Devices> {
    let names = device_answer(&mut ask, None)?;
    // One order, whatever the listing's: the drives by their letters, then
    // the volume names (review 2, item 1).
    let mut drives: Vec<&Vec<u16>> = names.iter().filter(|name| is_drive(name)).collect();
    drives.sort_by_key(|name| crate::pending::fold(name));
    let mut volumes: Vec<&Vec<u16>> = names
        .iter()
        .filter(|name| crate::pending::is_volume(name))
        .collect();
    volumes.sort();
    let mut map = crate::pending::Devices::new();
    for name in drives.into_iter().chain(volumes) {
        let mut asked: Vec<u16> = name.clone();
        asked.push(0);
        let Ok(targets) = device_answer(&mut ask, Some(&asked)) else {
            continue;
        };
        if let Some(device) = targets.first() {
            map.push((crate::pending::device_key(device), name.clone()));
        }
    }
    Ok(map)
}

/// Settles what a reading made through a [`Waiter`] answered (see
/// `Backend::read_at`): its own outcome, but for a reading that was
/// cancelled (`ERROR_OPERATION_ABORTED`: another program's opportunistic lock
/// held it, and was not let go of within the limits), which is refused as
/// [`WAITED`], and one abandoned (the wait could not be cancelled), refused
/// as [`UNREAD`]. Either way the reading failed, and the file it was for is
/// kept, as any file that cannot be read with certainty is.
pub(crate) fn read_settled<T>(waited: Waited<io::Result<T>>) -> io::Result<T> {
    match waited {
        Waited::Answered(Err(error))
            if error.raw_os_error() == i32::try_from(ERROR_OPERATION_ABORTED).ok() =>
        {
            Err(refused(io::ErrorKind::ResourceBusy, WAITED))
        }
        Waited::Answered(outcome) => outcome,
        Waited::Abandoned => Err(refused(io::ErrorKind::TimedOut, UNREAD)),
    }
}

/// How many calls of one walk may be abandoned on its volume (see
/// [`budgeted`]): a few, each of which may leave a thread waiting on
/// another program for as long as the system pleases (review finding F16).
pub(crate) const ABANDONED_LIMIT: u32 = 3;

/// Makes the call `call` through a waiter, within the budget of the walk
/// that `abandoned` counts (the calls of that walk that were abandoned, on
/// its one volume): once [`ABANDONED_LIMIT`] of them were, every further
/// reading or deletion of the walk is refused at once, as having waited on
/// another program ([`WAITED`]), and no further thread is started; each
/// call answered as abandoned counts one more (review finding F16).
pub(crate) fn budgeted<T>(
    abandoned: &Cell<u32>,
    call: impl FnOnce() -> io::Result<Waited<T>>,
) -> io::Result<Waited<T>> {
    if abandoned.get() >= ABANDONED_LIMIT {
        return Err(refused(io::ErrorKind::ResourceBusy, WAITED));
    }
    let outcome = call()?;
    if matches!(outcome, Waited::Abandoned) {
        abandoned.set(abandoned.get().saturating_add(1));
    }
    Ok(outcome)
}

/// Makes the call `job` through the waiter kept in `slot`, starting one if
/// there is none (see [`Waiter::run`] for `limits` and `cancel`). A waiter
/// that abandons its call is dropped, never used again: its thread may be
/// stuck in that call for as long as the system pleases.
///
/// The slot is held for the whole call, so that two removals running at
/// once in two threads of one process take turns, and no other call's
/// cancellation can reach the waiter's thread meanwhile.
pub(crate) fn with_waiter<T: Send + 'static>(
    slot: &Mutex<Option<Waiter<T>>>,
    job: Job<T>,
    limits: Limits,
    cancel: impl FnMut(&thread::JoinHandle<()>),
) -> io::Result<Waited<T>> {
    let mut kept = slot.lock().unwrap_or_else(PoisonError::into_inner);
    let serving = match kept.take() {
        Some(serving) => serving,
        None => Waiter::start()?,
    };
    let outcome = serving.run(job, limits, cancel);
    if matches!(outcome, Waited::Answered(_)) {
        *kept = Some(serving);
    }
    Ok(outcome)
}

// --- Deletions ----------------------------------------------------------------------

/// How a deletion takes effect, as the disposition that was accepted says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Semantics {
    /// POSIX semantics: the name leaves its folder when the deleting handle
    /// closes, whatever other handles remain.
    Posix,
    /// The classic disposition: the object goes when its last handle closes,
    /// whoever holds it; until then its name stays, marked.
    Classic,
}

/// The object of a deletion, held open by the handle that deletes it, as
/// the decisions below need it: the backend's own (`windows.rs`), and the
/// tests', which stand for answers that no file system at hand gives.
pub(crate) trait Deleting {
    /// Sets the information class `class` of the object to the 32-bit
    /// `value` (`NtSetInformationFile`), through a [`Waiter`], so that a
    /// wait on another program's opportunistic lock is cancelled after the
    /// limits of the object's volume (see [`limits`]): its answer, or its
    /// abandonment. Fails only if no thread could be started to make it.
    fn set(&self, class: i32, value: u32) -> io::Result<Waited<Result<(), Failure>>>;

    /// Whether the object is going now (`FileStandardInfo`; see
    /// [`delete_pending`]).
    fn pending(&self) -> io::Result<bool>;

    /// The attributes of the object (`FileAttributeTagInfo`), read through
    /// the deleting handle: what tells a read-only object from a mapped
    /// image when the system refuses the deletion of either with
    /// `STATUS_CANNOT_DELETE` (see [`cannot_delete`]).
    fn attributes(&self) -> io::Result<u32>;
}

/// Sets the class `class` of the object of `deletion` to `value`, and
/// settles what the waiter answered (see [`Waiter`]).
///
/// The call's own outcome stands, but for two answers:
///
/// - **cancelled** (`STATUS_CANCELLED`, after the limits): another program
///   held the object with an opportunistic lock and did not acknowledge its
///   break. Whether the call took effect before the cancellation reached it
///   is read from the system (`FileStandardInfo`): marked, it did, and that
///   is success; not marked, it did not, and the object is refused as held
///   by another program ([`WAITED`]), never counted, never taken for
///   deleted. A reading that fails is reported as its own error, the entry
///   not counted (finding R4 of the focused review of 1st December 2026,
///   which feared that a cancelled call might have taken effect all the
///   same: ruled out, since a call that Windows cancels is one that it did
///   not carry out, and the guest's trials of the race found none; see the
///   README);
/// - **abandoned** (the wait could not be cancelled within the limits): the
///   call may still take effect, whenever the system answers it, so it is
///   reported as unanswered ([`UNANSWERED`], `TimedOut`), neither refused
///   nor counted.
pub(crate) fn settled(
    deletion: &impl Deleting,
    class: i32,
    value: u32,
) -> io::Result<Result<(), Failure>> {
    match deletion.set(class, value)? {
        Waited::Answered(Err(failure)) if failure.status == Some(STATUS_CANCELLED) => {
            if deletion.pending()? {
                Ok(Ok(()))
            } else {
                Err(refused(io::ErrorKind::ResourceBusy, WAITED))
            }
        }
        Waited::Answered(outcome) => Ok(outcome),
        Waited::Abandoned => Err(refused(io::ErrorKind::TimedOut, UNANSWERED)),
    }
}

/// The error of a disposition of the object of `deletion` that the system
/// refused with `failure`.
///
/// `STATUS_CANNOT_DELETE` stands for two refusals that its Windows error
/// code (`ERROR_ACCESS_DENIED`) would hide alike: a read-only object, and a
/// file that a running program has mapped as an image (an executable, or a
/// library that it runs), which no one may delete while it is loaded. The
/// object's attributes, read through the deleting handle, tell them apart:
/// read-only, [`READ_ONLY`] (`PermissionDenied`); otherwise [`LOADED`]
/// (`ExecutableFileBusy`). A reading that fails is reported as its own
/// error. Every other failure is as [`Failure::into_error`] makes it.
///
/// The check foresees a read-only object by its attributes, but not a
/// loaded image: no open tells one, and to learn it the check would have to
/// ask the system to delete the file, while the check changes nothing at
/// all (the owner's decision of 1st December 2026). So a junk file that a
/// running program has loaded is met here, during the removal, which stops
/// part-way with this refusal, having removed only junk (a known
/// limitation, which the README states).
pub(crate) fn cannot_delete(deletion: &impl Deleting, failure: Failure) -> io::Error {
    if failure.status != Some(STATUS_CANNOT_DELETE) {
        return failure.into_error();
    }
    match deletion.attributes() {
        Ok(attributes) if attributes & FILE_ATTRIBUTE_READONLY != 0 => {
            refused(io::ErrorKind::PermissionDenied, READ_ONLY)
        }
        Ok(_) => refused(io::ErrorKind::ExecutableFileBusy, LOADED),
        Err(error) => error,
    }
}

/// Asks for the deletion of the object of `deletion`, through the handle
/// that examined it, and says how it takes effect.
///
/// `FileDispositionInformationEx` with `FILE_DISPOSITION_DELETE |
/// FILE_DISPOSITION_POSIX_SEMANTICS` first: the name leaves its folder when
/// the deleting handle closes, whatever other handles remain (an antivirus
/// scanner's, the indexer's, the walk's own on a directory). The classic
/// `FileDispositionInformation` (`DeleteFile` = 1, a `BOOLEAN` in the first
/// byte) is asked for where the volume is known to be `classic` (a network
/// share, FAT, exFAT: see [`classic`]), so that it costs no refused call,
/// and where the file system turns out not to know the class or the flag
/// (see [`UNSUPPORTED`]); never after a refusal, which the classic
/// disposition would meet as well. A directory that is not empty is refused
/// (`ERROR_DIR_NOT_EMPTY`, which the standard library reports as
/// `DirectoryNotEmpty`, on which the walk lists it again), and so is a
/// read-only object, or a file that a running program has loaded
/// (`STATUS_CANNOT_DELETE`; see [`cannot_delete`]). Each call is bounded
/// (see [`settled`]).
pub(crate) fn dispose(deletion: &impl Deleting, classic: bool) -> io::Result<Semantics> {
    if !classic {
        match settled(
            deletion,
            FILE_DISPOSITION_INFORMATION_EX,
            FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS,
        )? {
            Ok(()) => return Ok(Semantics::Posix),
            Err(failure) if failure.unsupported() => {}
            Err(failure) => return Err(cannot_delete(deletion, failure)),
        }
    }
    settled(deletion, FILE_DISPOSITION_INFORMATION, 1)?
        .map_err(|failure| cannot_delete(deletion, failure))?;
    Ok(Semantics::Classic)
}

/// The answer of the check's last open of a file on a volume where a
/// deletion takes effect only once every handle has closed (see
/// [`classic`]): an open with the deletion's access that shares nothing
/// (`probe`).
///
/// A sharing violation means that another program holds the file with
/// access to its data, or the right to delete it (the check's own handle
/// is closed by then): deleted, the file would stay in its folder, marked,
/// until that program closed it, and its folder could not be removed (the
/// removal would stop part-way on a tree that did not change; finding RW-2
/// of the final review). It is refused as such ([`LINGERING`]). Anything
/// else is no refusal: the file can go now, or it has gone, or the open
/// met a folder (this look is for files: a folder held open by a program
/// that shares its deletion, such as Explorer watching it, lets it go when
/// told that it is being deleted). A program that holds the file for its
/// attributes alone takes no part in sharing, and cannot be seen so: such a
/// file still lingers, and is then not counted (see [`after_removal`]).
pub(crate) fn lingering(probe: io::Result<()>) -> io::Result<()> {
    match probe {
        Err(error) if in_use(&error) => Err(refused(io::ErrorKind::ResourceBusy, LINGERING)),
        _ => Ok(()),
    }
}

/// The words of a directory whose disposition the system accepted without
/// marking it (the same words as the Python package's).
pub(crate) const UNMARKED: &str =
    "the system accepted its deletion, but did not mark it for deletion";

/// Proves, from a `FILE_STANDARD_INFO` read through the deleting handle
/// after its disposition was set (`answer`), that the system marked the
/// object for deletion: success is never assumed. A server that accepts a
/// disposition and then ignores it (finding RA3 of the review of the
/// Windows engines: a folder kept over SMB and reported removed) is caught
/// here, and the folder is taken for one that is not empty, which the walk
/// lists again (`DirectoryNotEmpty`, as the Python package reports it:
/// finding TP11 of the final review).
pub(crate) fn proven_pending(answer: Result<Vec<u8>, Failure>) -> io::Result<()> {
    if delete_pending(&answer.map_err(Failure::into_error)?)? {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::DirectoryNotEmpty, UNMARKED))
    }
}

/// Judges the look taken at the name of an entry once the handle that
/// deleted it has closed: `look` is the identity of what holds the name now,
/// or why nothing could be read, `deleted` that of the entry deleted, and
/// `directory` whether it was a directory. Taken after every directory's
/// deletion, and after a file's where the disposition was classic.
///
/// Nothing under the name is success, and so is another object under it
/// (the entry deleted went; something else took its name). An entry still
/// marked for deletion ([`being_deleted`]) has not gone yet: another
/// program holds it, and it goes when that program closes it (the classic
/// disposition); its error, `NotFound`, tells the walk not to count it,
/// since only a deletion that has taken effect is counted (finding RW-2 of
/// the final review), and its folder cannot be removed meanwhile. The very
/// entry still there, unmarked, was kept: a directory is reported as not
/// empty, as a file system that keeps a folder at the close does for a
/// folder that is not, and a file as kept. Any other failure (access denied
/// included) proves nothing, and is reported as it is.
pub(crate) fn after_removal(
    look: io::Result<Identity>,
    deleted: Identity,
    directory: bool,
) -> io::Result<()> {
    match look {
        Err(error) if error.kind() == io::ErrorKind::NotFound && refusal(&error).is_none() => {
            Ok(())
        }
        Err(error) => Err(error),
        Ok(now) if !now.differs(deleted) && directory => Err(io::Error::new(
            io::ErrorKind::DirectoryNotEmpty,
            "it was not empty when it was to be deleted",
        )),
        Ok(now) if !now.differs(deleted) => Err(io::Error::other(KEPT)),
        Ok(_) => Ok(()),
    }
}

/// The words of a file that the system accepted to delete and kept (the
/// same words as the Python package's).
pub(crate) const KEPT: &str = "the system accepted its deletion, and it is still there";

// --- Kinds and metadata -----------------------------------------------------------

/// The kind of an object, from its attributes, its reparse tag and its type
/// (`GetFileType`).
///
/// Decided by [`windows_kind`], the one function that also decides the
/// kinds the standard library reports ([`FileKind::of`]): a reparse point
/// whose tag is a name surrogate (a symbolic link, a junction, a volume
/// mount point) is a symbolic link; any other reparse point (a cloud
/// placeholder, a deduplicated file) is a reparse point; then a directory;
/// then a file on a disk. What is none of these is a character device or a
/// pipe by its type, or something else; none of them is ever junk, and none
/// can be reached relative to a folder on a disk.
pub(crate) const fn entry_kind(attributes: u32, tag: u32, file_type: u32) -> FileKind {
    let symlink = attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 && tag & NAME_SURROGATE != 0;
    let kind = windows_kind(
        symlink,
        attributes,
        attributes & FILE_ATTRIBUTE_DIRECTORY != 0,
        file_type == FILE_TYPE_DISK,
    );
    match (kind, file_type) {
        (FileKind::Other, FILE_TYPE_CHAR) => FileKind::CharDevice,
        (FileKind::Other, FILE_TYPE_PIPE) => FileKind::Fifo,
        _ => kind,
    }
}

/// What the backend reads of an open object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Examined {
    /// Its kind (see [`entry_kind`]).
    pub(crate) kind: FileKind,
    /// Its attributes (`FILE_ATTRIBUTE_*`).
    pub(crate) attributes: u32,
    /// The serial number of its volume.
    pub(crate) device: u64,
    /// Its file identifier on that volume.
    pub(crate) inode: u128,
    /// The newest of its creation, last write and change times (see
    /// [`basic_newest`]).
    pub(crate) newest: Option<SystemTime>,
    /// Its last write time (see [`basic_modified`]).
    pub(crate) modified: Option<SystemTime>,
}

impl Examined {
    /// Its identity.
    pub(crate) const fn identity(&self) -> Identity {
        Identity {
            device: Some(self.device),
            inode: Some(self.inode),
        }
    }
}

/// The [`Meta`] of an object examined as an entry of its directory, whose
/// own removal is then judged by it.
///
/// A read-only file or folder cannot be deleted (the disposition is
/// refused), so the attribute makes it immutable and the check predicts the
/// refusal. Windows has no owners in the Unix sense, no sticky bit and no
/// mount identity apart from the volume (a volume mounted on a folder is a
/// reparse point, which is never entered).
pub(crate) const fn entry_meta(examined: &Examined) -> Meta {
    Meta {
        kind: examined.kind,
        device: Some(examined.device),
        inode: Some(examined.inode),
        mount: None,
        owner: None,
        sticky: false,
        immutable: matches!(examined.kind, FileKind::RegularFile | FileKind::Directory)
            && examined.attributes & FILE_ATTRIBUTE_READONLY != 0,
        newest: examined.newest,
        modified: examined.modified,
    }
}

/// The [`Meta`] of an open directory, whose entries are then judged by it.
///
/// Here the read-only attribute is not immutability: Windows does not
/// honour it on a folder for the folder's contents, and Explorer sets it on
/// every customised folder (Documents, Pictures, a folder with a
/// `desktop.ini`) as a mere marker. A folder so marked lets its entries be
/// removed; only its own removal is refused, which [`entry_meta`] reports.
pub(crate) const fn directory_meta(examined: &Examined) -> Meta {
    let mut meta = entry_meta(examined);
    meta.immutable = false;
    meta
}

/// Checks that an object opened for its deletion is what the walk expects:
/// a plain object of the kind `wanted` (a file, or a directory), with the
/// identity `expected` where that is known.
///
/// A junction, a link, a placeholder or any other reparse point is refused,
/// and goes nowhere, not even as a link: a link is never junk. A file met
/// where a directory is wanted is `NotADirectory`. Another identity means
/// the entry was moved or replaced since the walk examined it ([`MOVED`]).
pub(crate) fn verified(
    examined: &Examined,
    wanted: FileKind,
    expected: Identity,
) -> io::Result<()> {
    if examined.kind != wanted {
        return Err(match (wanted, examined.kind) {
            (FileKind::Directory, FileKind::RegularFile) => {
                io::Error::new(io::ErrorKind::NotADirectory, "it is not a directory")
            }
            (FileKind::Directory, _) => io::Error::other(NOT_PLAIN_DIRECTORY),
            _ => io::Error::other(NOT_PLAIN_FILE),
        });
    }
    if examined.identity().differs(expected) {
        return Err(io::Error::other(MOVED));
    }
    Ok(())
}

/// The reason given for an object met where a plain directory is wanted (to
/// be walked, or deleted) that is a junction, a directory link or another
/// reparse point (the same words as the Python package's).
const NOT_PLAIN_DIRECTORY: &str = "it is not a plain directory: it is a junction, a link or another reparse point, which is never entered or removed";
/// The reason given for an object met where a plain file is wanted (to be
/// deleted) that is a link or another reparse point (the same words as the
/// Python package's).
const NOT_PLAIN_FILE: &str = "it is not a plain file: it is a junction, a link or another reparse point, which is never entered or removed";

/// The error for an object opened as a directory to walk that is not a
/// plain directory: a junction, a directory link or another reparse point,
/// none of which is ever entered (a file never gets this far: the open
/// itself refuses it, as `FILE_DIRECTORY_FILE` asks).
pub(crate) fn not_entered() -> io::Error {
    io::Error::new(io::ErrorKind::NotADirectory, NOT_PLAIN_DIRECTORY)
}

#[cfg(test)]
mod tests {
    //! Tests of every reading and every decision, with the answers the
    //! system gives built by hand: on every platform, including the answers
    //! that no file system at hand can be made to give.

    use std::cell::RefCell;

    use super::*;

    /// A failure of a Win32 call.
    fn failure(code: u32) -> Failure {
        Failure::win32(code)
    }

    /// The bytes of one entry of a chain: the offset of the next entry, the
    /// length of the name at `length_offset`, the name at `name_offset`,
    /// padded to `size` bytes at least.
    fn entry(
        following: u32,
        name: &[u16],
        length_offset: usize,
        name_offset: usize,
        size: usize,
    ) -> Vec<u8> {
        let name_bytes: Vec<u8> = name.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        let mut raw = vec![0_u8; size.max(name_offset + name_bytes.len())];
        raw[..4].copy_from_slice(&following.to_le_bytes());
        let length = u32::try_from(name_bytes.len()).expect("a short name");
        raw[length_offset..length_offset + 4].copy_from_slice(&length.to_le_bytes());
        raw[name_offset..name_offset + name_bytes.len()].copy_from_slice(&name_bytes);
        raw
    }

    /// A buffer of a listing holding `names`, chained, in entries of the
    /// shape `shape`; each entry of a shape that identifies its entries
    /// carries the identifier 1000 plus its index.
    fn listing_buffer(names: &[&[u16]], shape: Shape) -> Vec<u8> {
        let mut raw = Vec::new();
        for (index, name) in names.iter().enumerate() {
            let size = (shape.name_offset + name.len() * 2).next_multiple_of(8);
            let following = if index + 1 == names.len() {
                0
            } else {
                u32::try_from(size).expect("a small entry")
            };
            let mut one = entry(
                following,
                name,
                DIRECTORY_NAME_LENGTH_OFFSET,
                shape.name_offset,
                size,
            );
            one.resize(size, 0);
            if let Some(at) = shape.id_offset {
                let id = 1000 + u64::try_from(index).expect("a small index");
                one[at..at + 8].copy_from_slice(&id.to_le_bytes());
            }
            raw.extend(one);
        }
        raw
    }

    /// The entries named `names`, identified as [`listing_buffer`]
    /// identifies them (from `first`), or not.
    fn listed(names: &[Vec<u16>], first: Option<u64>) -> Vec<Listed> {
        names
            .iter()
            .zip(0..)
            .map(|(name, index)| Listed {
                name: name.clone(),
                id: first.map(|first| first + index),
            })
            .collect()
    }

    /// The UTF-16 units of `text`.
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    /// What a staged call of [`Deleting::set`] answers.
    #[derive(Debug, Clone, Copy)]
    enum Answer {
        /// The call succeeded.
        Done,
        /// The call failed (or was cancelled: `STATUS_CANCELLED`).
        Failed(Failure),
        /// The call was abandoned to its thread.
        Abandoned,
        /// No thread could be started to make the call.
        NoThread,
    }

    /// A deletion staged by hand, as no file system at hand answers: each
    /// call of `set` takes the next of its answers and records what it was
    /// asked; `pending` says what the system would say of the mark (`None`:
    /// it cannot be read), and `attributes` what it would say of the
    /// entry's attributes (`None`: they cannot be read).
    struct Staged {
        /// The answers still to give, in order.
        answers: RefCell<Vec<Answer>>,
        /// What was asked: each class and value.
        asked: RefCell<Vec<(i32, u32)>>,
        /// Whether the entry is marked, or `None` if that cannot be read.
        marked: Option<bool>,
        /// The entry's attributes, or `None` if they cannot be read.
        attributes: Option<u32>,
    }

    impl Staged {
        /// A deletion whose calls answer `answers`, in order, marked if
        /// asked.
        fn new(answers: Vec<Answer>) -> Self {
            Self {
                answers: RefCell::new(answers),
                asked: RefCell::default(),
                marked: Some(true),
                attributes: Some(0),
            }
        }

        /// The same, marked as `marked` says (or unreadable).
        fn marked(mut self, marked: Option<bool>) -> Self {
            self.marked = marked;
            self
        }

        /// The same, with the attributes `attributes` (or unreadable).
        fn attributes(mut self, attributes: Option<u32>) -> Self {
            self.attributes = attributes;
            self
        }

        /// Every class and value asked so far.
        fn asked(&self) -> Vec<(i32, u32)> {
            self.asked.borrow().clone()
        }
    }

    impl Deleting for Staged {
        fn set(&self, class: i32, value: u32) -> io::Result<Waited<Result<(), Failure>>> {
            self.asked.borrow_mut().push((class, value));
            match self.answers.borrow_mut().remove(0) {
                Answer::Done => Ok(Waited::Answered(Ok(()))),
                Answer::Failed(failure) => Ok(Waited::Answered(Err(failure))),
                Answer::Abandoned => Ok(Waited::Abandoned),
                Answer::NoThread => Err(io::Error::other("no thread")),
            }
        }

        fn pending(&self) -> io::Result<bool> {
            self.marked.ok_or_else(|| io::Error::from_raw_os_error(6))
        }

        fn attributes(&self) -> io::Result<u32> {
            self.attributes
                .ok_or_else(|| io::Error::from_raw_os_error(6))
        }
    }

    /// Every status that keeps its own meaning becomes its own kind; every
    /// other failure keeps its Windows error code; unsupported classes are
    /// recognised, and nothing else is.
    #[test]
    fn failures_become_the_errors_the_walk_understands() {
        // Deleted under the handle: gone, and nothing more.
        let deleted = Failure::native(STATUS_FILE_DELETED.cast_signed(), 5).into_error();
        assert_eq!(deleted.kind(), io::ErrorKind::NotFound);
        assert_eq!(deleted.raw_os_error(), None);
        assert_eq!(deleted.to_string(), DELETED);
        assert_eq!(refusal(&deleted), None);
        // Being deleted by another program, which still holds it: gone, but
        // saying so, with the refusal that the check reports.
        let pending = Failure::native(STATUS_DELETE_PENDING.cast_signed(), 5).into_error();
        assert_eq!(pending.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            refusal(&pending),
            Some(Refusal {
                kind: io::ErrorKind::ResourceBusy,
                reason: crate::remove_empty::backend::BEING_DELETED
            })
        );
        let directory = Failure::native(STATUS_FILE_IS_A_DIRECTORY.cast_signed(), 5).into_error();
        assert_eq!(directory.kind(), io::ErrorKind::IsADirectory);
        // STATUS_SHARING_VIOLATION keeps ERROR_SHARING_VIOLATION.
        let shared = Failure::native(0xC000_0043_u32.cast_signed(), 32);
        assert_eq!(shared.status, Some(0xC000_0043));
        assert_eq!(shared.into_error().raw_os_error(), Some(32));
        assert_eq!(failure(145).into_error().raw_os_error(), Some(145));
        assert_eq!(
            failure(u32::MAX).into_error().raw_os_error(),
            Some(i32::MAX)
        );
        for code in [1, 50, 87, 124] {
            assert!(failure(code).unsupported(), "{code}");
        }
        for code in [2, 5, 18, 32, 33, 38, 145, 234] {
            assert!(!failure(code).unsupported(), "{code}");
        }
    }

    /// Sharing and lock violations are recognised by their codes alone.
    #[test]
    fn violations_are_recognised() {
        assert!(in_use(&io::Error::from_raw_os_error(32)));
        assert!(in_use(&io::Error::from_raw_os_error(33)));
        assert!(!in_use(&io::Error::from_raw_os_error(5)));
        assert!(!in_use(&io::Error::from_raw_os_error(-32)));
        assert!(!in_use(&io::Error::from(io::ErrorKind::ResourceBusy)));
    }

    /// The check foresees its refusals from the Windows code alone, in one
    /// list shared with the Python package (finding TP4 of the final
    /// review): a denial, a write-protected medium, a read-only share, and
    /// another program's handle, each with its own words and kind; a refusal
    /// that the error carries already stands; every other failure foretells
    /// nothing, whatever kind a language makes of it (19 is a read-only file
    /// system to Rust, 21, 31 and 65 are uncategorised; 161 and 206 are
    /// invalid names, which `CPython` takes for "not found").
    #[test]
    fn deletion_checks_refuse_denials_and_violations() {
        let expected = [
            (5, io::ErrorKind::PermissionDenied, DENIED),
            (19, io::ErrorKind::ReadOnlyFilesystem, WRITE_PROTECTED),
            (65, io::ErrorKind::PermissionDenied, SHARE_DENIED),
            (32, io::ErrorKind::ResourceBusy, IN_USE),
            (33, io::ErrorKind::ResourceBusy, IN_USE),
        ];
        for (code, kind, reason) in expected {
            assert_eq!(foreseen(code), Some(Refusal { kind, reason }), "{code}");
            let refused = deletion_check(io::Error::from_raw_os_error(code.cast_signed()))
                .expect_err("a refusal");
            assert_eq!(refused.kind(), kind, "{code}");
            assert_eq!(refused.to_string(), reason, "{code}");
        }
        for code in [
            2, 3, 16, 20, 21, 31, 82, 83, 87, 108, 123, 145, 161, 206, 1117,
        ] {
            assert_eq!(foreseen(code), None, "{code}");
            assert!(
                deletion_check(io::Error::from_raw_os_error(code.cast_signed())).is_ok(),
                "{code}"
            );
        }
        for unanswered in [
            io::Error::from(io::ErrorKind::NotFound),
            io::Error::from(io::ErrorKind::InvalidInput),
            io::Error::other(MOVED),
        ] {
            assert!(deletion_check(unanswered).is_ok());
        }
        let pending = deletion_check(being_deleted()).expect_err("being deleted");
        assert_eq!(pending.kind(), io::ErrorKind::NotFound);
        assert!(refusal(&pending).is_some());
    }

    /// An open that shares no deletion meets a sharing or lock violation
    /// and is tried again, up to five more times, each after a pause of 20
    /// milliseconds; it succeeds as soon as the holder steps aside, and the
    /// refusal stands once the attempts are spent. Any other failure, and
    /// every open that shares deletion, is returned at once. The pauses are
    /// recorded, never slept.
    #[test]
    fn opens_for_deletion_wait_briefly_for_their_holders() {
        assert_eq!(HELD_OPEN_RETRIES, 5);
        assert_eq!(HELD_OPEN_PAUSE, Duration::from_millis(20));
        // A holder that steps aside after the third attempt, met by the
        // deletion's open, a folder's pin, the check's last look, or the
        // reading of a companion (which shares everything, but completes at
        // once on an oplock all the same).
        for (options, code) in [
            (open_options(SHARE_KEEP, 0), ERROR_SHARING_VIOLATION),
            (open_options(SHARE_KEEP, 0), ERROR_LOCK_VIOLATION),
            (open_options(SHARE_NONE, 0), ERROR_SHARING_VIOLATION),
            (reading_options(0), ERROR_SHARING_VIOLATION),
        ] {
            let (mut attempts, mut pauses) = (0, Vec::new());
            let opened = retrying(
                options,
                || {
                    attempts += 1;
                    if attempts < 3 {
                        Err(failure(code))
                    } else {
                        Ok(attempts)
                    }
                },
                |pause| pauses.push(pause),
            );
            assert_eq!(opened, Ok(3), "{code}");
            assert_eq!(pauses, [HELD_OPEN_PAUSE; 2], "{code}");
        }
        // A holder that never steps aside: six attempts, five pauses (100
        // milliseconds in all), and the violation stands.
        let (mut attempts, mut pauses) = (0, Vec::new());
        let refused = retrying(
            open_options(SHARE_KEEP, 0),
            || -> Result<(), Failure> {
                attempts += 1;
                Err(failure(ERROR_SHARING_VIOLATION))
            },
            |pause| pauses.push(pause),
        );
        assert_eq!(refused, Err(failure(ERROR_SHARING_VIOLATION)));
        assert_eq!(attempts, HELD_OPEN_RETRIES + 1);
        assert_eq!(pauses.iter().sum::<Duration>(), Duration::from_millis(100));
        // Another failure, and any failure of an open that would wait on an
        // oplock (one that shares deletion, for attributes alone): at once,
        // no pause.
        for (options, code) in [
            (open_options(SHARE_KEEP, 0), 5),
            (open_options(SHARE_ALL, 0), ERROR_SHARING_VIOLATION),
            (open_options(SHARE_ALL, 0), ERROR_LOCK_VIOLATION),
        ] {
            // One attempt, so no pause (a pause comes only before a retry).
            let mut attempts = 0;
            let outcome = retrying(
                options,
                || -> Result<(), Failure> {
                    attempts += 1;
                    Err(failure(code))
                },
                drop,
            );
            assert_eq!(outcome, Err(failure(code)));
            assert_eq!(attempts, 1, "{options:#x} {code}");
        }
        assert!(failure(32).held_open() && failure(33).held_open());
        assert!(!failure(5).held_open() && !failure(145).held_open());
    }

    /// Every open that shares no deletion (the check's, the deletion's, a
    /// folder's pin, the check's last look) completes at once if it breaks
    /// an oplock (findings RS3 and PW2); an open that shares everything,
    /// for attributes alone, is left as it is.
    #[test]
    fn opens_for_deletion_never_wait_on_oplocks() {
        for (share, options) in [
            (SHARE_KEEP, FILE_NON_DIRECTORY_FILE),
            (SHARE_KEEP, FILE_DIRECTORY_FILE),
            (SHARE_KEEP, 0),
            (
                SHARE_KEEP,
                FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            ),
            (SHARE_NONE, FILE_NON_DIRECTORY_FILE),
        ] {
            assert_eq!(
                open_options(share, options),
                options | FILE_COMPLETE_IF_OPLOCKED
            );
        }
        assert_eq!(open_options(SHARE_ALL, 0), 0);
        // The reading of a file's content shares everything, but completes
        // at once on an oplock all the same.
        for options in [0, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT] {
            assert_eq!(
                reading_options(options),
                options | FILE_COMPLETE_IF_OPLOCKED
            );
        }
    }

    /// A value of the list of reboot operations: absent, an empty list;
    /// read, cut to what was written; too large for the buffer, asked again
    /// at the size the system reported, and again while it grows (or, a
    /// size no larger than the buffer reported, at twice the buffer); a
    /// size beyond the cap, a value still growing after every attempt, or a
    /// refusal, an error (the call fails closed).
    #[test]
    fn the_list_of_reboot_operations_is_read() {
        assert_eq!(
            pending_value(|_| Err(Failure::win32(ERROR_FILE_NOT_FOUND))).expect("read"),
            None
        );
        let value =
            pending_value(|capacity| Ok(Reading::Read(4, vec![0x41; capacity / 2]))).expect("read");
        assert_eq!(value, Some(vec![0x41, 0x41]));
        let mut asked = Vec::new();
        let value = pending_value(|capacity| {
            asked.push(capacity);
            Ok(match asked.len() {
                1 => Reading::Needs(300_000),
                2 => Reading::Needs(1_000_000),
                3 => Reading::Needs(10),
                _ => Reading::Read(2, vec![0x42; capacity / 2]),
            })
        })
        .expect("read");
        assert_eq!(value, Some(vec![0x42]));
        assert_eq!(asked, [4096, 300_000, 1_000_000, 2_000_000]);
        let exact = pending_value(|capacity| {
            Ok(if capacity == PENDING_VALUE_CAP {
                Reading::Read(2, vec![0x43; 1])
            } else {
                Reading::Needs(PENDING_VALUE_CAP)
            })
        })
        .expect("read at the cap");
        assert_eq!(exact, Some(vec![0x43]));
        assert_eq!(Reading::Read(2, vec![7]).read(), Some((2, vec![7])));
        assert_eq!(Reading::Needs(9).read(), None);
        assert_eq!(Reading::Needs(9).needs(), Some(9));
        assert_eq!(Reading::Read(2, vec![7]).needs(), None);
        // A size reported no larger than the buffer refused doubles it, but
        // never beyond the cap; refused at the cap, the value is unread once
        // the attempts run out (review 2, item 3).
        let mut capacities = Vec::new();
        let capped = pending_value(|capacity| {
            capacities.push(capacity);
            Ok(if capacities.len() == 1 {
                Reading::Needs(PENDING_VALUE_CAP - 1)
            } else {
                Reading::Needs(5)
            })
        })
        .expect_err("refused at the cap");
        assert!(capped.to_string().contains("kept growing"), "{capped}");
        assert_eq!(capacities[1], PENDING_VALUE_CAP - 1);
        assert!(
            capacities[2..]
                .iter()
                .all(|&capacity| capacity == PENDING_VALUE_CAP),
            "{capacities:?}"
        );
        let huge = pending_value(|_| Ok(Reading::Needs(PENDING_VALUE_CAP + 1)))
            .expect_err("beyond the cap");
        assert!(huge.to_string().contains("too large"), "{huge}");
        let mut size = 4096;
        let growing = pending_value(|_| {
            size += 2;
            Ok(Reading::Needs(size))
        })
        .expect_err("still growing");
        assert!(growing.to_string().contains("kept growing"), "{growing}");
        let denied =
            pending_value(|_| Err(Failure::win32(ERROR_ACCESS_DENIED))).expect_err("denied");
        assert_eq!(
            denied.raw_os_error(),
            i32::try_from(ERROR_ACCESS_DENIED).ok()
        );
    }

    /// The two values of the list are read as one, in the session manager's
    /// order: absent where both are; either alone; both, one after the
    /// other with a NUL between them; an error where either could not be
    /// read (review finding R2).
    #[test]
    fn both_values_of_the_list_are_merged() {
        let some = |units: &[u16]| Ok(Some(units.to_vec()));
        let failing = || Err(io::Error::other("refused"));
        assert_eq!(merged(Ok(None), Ok(None)).expect("merged"), None);
        assert_eq!(
            merged(some(&[1, 0]), Ok(None)).expect("merged"),
            Some(vec![1, 0])
        );
        assert_eq!(
            merged(Ok(None), some(&[2, 0])).expect("merged"),
            Some(vec![2, 0])
        );
        assert_eq!(
            merged(some(&[1, 0]), some(&[2, 0])).expect("merged"),
            Some(vec![1, 0, 0, 2, 0])
        );
        assert!(merged(failing(), Ok(None)).is_err());
        assert!(merged(Ok(None), failing()).is_err());
        assert!(merged(some(&[1]), failing()).is_err());
    }

    /// The map of devices: every DOS device name listed (asked again,
    /// larger, while the answer does not fit); each drive, in the order of
    /// the letters whatever the listing's, then each volume name, well
    /// formed or not, asked for the device it stands for, keyed without a
    /// trailing separator; every name kept, several to a device; other
    /// names, names that cannot be asked for, and names that stand for
    /// nothing left out; a listing that cannot be had, or that never fits,
    /// an error (review 2, item 1).
    #[test]
    fn devices_are_mapped_to_drives_and_volumes() {
        let text = |units: &[u16]| String::from_utf16_lossy(units);
        let answer = |strings: &[&str], capacity: usize| -> Result<(usize, Vec<u16>), Failure> {
            let mut units: Vec<u16> = Vec::new();
            for string in strings {
                units.extend(string.encode_utf16());
                units.push(0);
            }
            units.push(0);
            if units.len() > capacity {
                return Err(Failure::win32(ERROR_INSUFFICIENT_BUFFER));
            }
            let stored = units.len();
            units.resize(capacity, 0);
            Ok((stored, units))
        };
        let volume = "Volume{01234567-89ab-cdef-0123-456789abcdef}";
        let other = "Volume{fedcba98-7654-3210-fedc-ba9876543210}";
        let padding = "x".repeat(20_000);
        let mut listings = 0;
        let map = device_map(|name, capacity| match name.map(&text) {
            None => {
                listings += 1;
                answer(
                    &[
                        "PhysicalDrive0",
                        other,
                        volume,
                        "q:",
                        "W:",
                        "C:",
                        "D:",
                        "E:",
                        "GLOBALROOT",
                        "Volume{",
                        "Volume{aaaa}",
                        &padding,
                    ],
                    capacity,
                )
            }
            Some(name) if name == "C:\u{0}" || name == "q:\u{0}" => {
                answer(&[r"\Device\HarddiskVolume3"], capacity)
            }
            Some(name) if name == "W:\u{0}" => answer(&[r"\Device\HarddiskVolume11\"], capacity),
            Some(name) if name == "Volume{aaaa}\u{0}" => {
                answer(&[r"\Device\HarddiskVolume5"], capacity)
            }
            Some(name) if name == format!("{volume}\u{0}") => {
                answer(&[r"\Device\HarddiskVolume3", r"\Device\Ignored"], capacity)
            }
            Some(name) if name == format!("{other}\u{0}") => {
                answer(&[r"\Device\HarddiskVolume7"], capacity)
            }
            Some(name) if name == "D:\u{0}" => answer(&[], capacity),
            // E:, gone since the listing.
            Some(_) => Err(Failure::win32(ERROR_FILE_NOT_FOUND)),
        })
        .expect("mapped");
        assert_eq!(listings, 2, "asked again, larger");
        let named: Vec<(String, String)> = map
            .iter()
            .map(|(device, name)| (text(device), text(name)))
            .collect();
        assert_eq!(
            named,
            [
                (r"\DEVICE\HARDDISKVOLUME3".to_owned(), "C:".to_owned()),
                (r"\DEVICE\HARDDISKVOLUME3".to_owned(), "q:".to_owned()),
                (r"\DEVICE\HARDDISKVOLUME11".to_owned(), "W:".to_owned()),
                (r"\DEVICE\HARDDISKVOLUME3".to_owned(), volume.to_owned()),
                (
                    r"\DEVICE\HARDDISKVOLUME5".to_owned(),
                    "Volume{aaaa}".to_owned()
                ),
                (r"\DEVICE\HARDDISKVOLUME7".to_owned(), other.to_owned()),
            ]
        );
        assert!(device_map(|_, _| Err(Failure::win32(ERROR_ACCESS_DENIED))).is_err());
        assert!(device_map(|_, _| Err(Failure::win32(ERROR_INSUFFICIENT_BUFFER))).is_err());
        assert!(is_drive(&[u16::from(b'z'), u16::from(b':')]));
        assert!(!is_drive(&[u16::from(b'1'), u16::from(b':')]));
        assert!(!is_drive(&[0x100, u16::from(b':')]));
        assert!(!is_drive(&[u16::from(b'C'), u16::from(b';')]));
    }

    /// The calls of one walk that need a waiter are made until a few of them
    /// were abandoned: each abandoned answer counts one, nothing else does,
    /// and once the limit is reached every further call is refused at once
    /// as having waited, without being made (review finding F16).
    #[test]
    fn abandoned_calls_are_bounded() {
        let abandoned = Cell::new(0);
        let made = Cell::new(0_u32);
        let answering = || {
            made.set(made.get() + 1);
            Ok(Waited::Answered(7_u8))
        };
        for _ in 0..5 {
            let answered = budgeted(&abandoned, answering);
            assert!(matches!(answered, Ok(Waited::Answered(7))));
        }
        assert_eq!((abandoned.get(), made.get()), (0, 5));
        for _ in 0..ABANDONED_LIMIT {
            let given_up = budgeted::<u8>(&abandoned, || {
                made.set(made.get() + 1);
                Ok(Waited::Abandoned)
            });
            assert!(matches!(given_up, Ok(Waited::Abandoned)));
        }
        assert_eq!(
            (abandoned.get(), made.get()),
            (ABANDONED_LIMIT, 5 + ABANDONED_LIMIT)
        );
        let refused = budgeted(&abandoned, answering).expect_err("over the budget");
        assert_eq!(refused.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(refused.to_string(), WAITED);
        assert_eq!(made.get(), 5 + ABANDONED_LIMIT, "the call was not made");
        let failing = Cell::new(0);
        assert!(budgeted::<u8>(&failing, || Err(io::Error::other("no thread"))).is_err());
        assert_eq!(failing.get(), 0);
    }

    /// A reading made through a waiter answers its own outcome, but for one
    /// that was cancelled (another program's oplock held it) and one that
    /// was abandoned: both failures, in their own words, so that the file
    /// is kept (fail closed).
    #[test]
    fn readings_are_bounded_and_settled() {
        assert_eq!(read_settled(Waited::Answered(Ok(7))).expect("read"), 7);
        let other = read_settled::<()>(Waited::Answered(Err(io::Error::from_raw_os_error(5))))
            .expect_err("failed");
        assert_eq!(other.raw_os_error(), Some(5));
        let cancelled = read_settled::<()>(Waited::Answered(Err(io::Error::from_raw_os_error(
            i32::try_from(ERROR_OPERATION_ABORTED).expect("small"),
        ))))
        .expect_err("cancelled");
        assert_eq!(cancelled.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(cancelled.to_string(), WAITED);
        let abandoned = read_settled::<()>(Waited::Abandoned).expect_err("abandoned");
        assert_eq!(abandoned.kind(), io::ErrorKind::TimedOut);
        assert_eq!(abandoned.to_string(), UNREAD);
    }

    /// An open of a folder to be held (pinned) that meets another program's
    /// handle is the refusal of a folder held so, in its own words;
    /// anything else is as it came.
    #[test]
    fn pinned_opens_tell_held_folders_apart() {
        assert_eq!(pinned(Ok(7)).ok(), Some(7));
        for code in [32, 33] {
            let busy = pinned::<()>(Err(io::Error::from_raw_os_error(code))).expect_err("held");
            assert_eq!(busy.kind(), io::ErrorKind::ResourceBusy, "{code}");
            assert_eq!(busy.to_string(), IN_USE);
            assert!(refusal(&busy).is_some());
        }
        let denied = pinned::<()>(Err(io::Error::from_raw_os_error(5))).expect_err("denied");
        assert_eq!(denied.raw_os_error(), Some(5));
    }

    /// Only a single name can be opened relative to a directory; device
    /// names, trailing dots and spaces, and unpaired surrogates are names.
    /// A name that passes carries its exact size in bytes, the longest
    /// included.
    #[test]
    fn names_must_be_single_components() {
        for refused in ["", ".", "..", "a\\b", "a/b", "a:b", "a:$DATA", "a\0b"] {
            let error = single_name(&wide(refused)).expect_err(refused);
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{refused:?}");
        }
        assert!(single_name(&vec![0x61; MAX_NAME_UNITS + 1]).is_err());
        // Far too long for any count: refused, never shortened.
        assert!(single_name(&vec![0x61; usize::from(u16::MAX) + 7]).is_err());
        let longest = vec![0x61; MAX_NAME_UNITS];
        let name = single_name(&longest).expect("the longest name");
        assert_eq!(name.bytes(), 0xFFFE);
        assert_eq!(name.units(), longest.as_slice());
        let short = wide("a.temp");
        let name = single_name(&short).expect("a name");
        assert_eq!((name.units(), name.bytes()), (short.as_slice(), 12));
        for accepted in [
            "a.temp",
            "...",
            ".DS_Store",
            "@eaDir",
            "x.",
            "y ",
            "CON",
            "aux.temp",
        ] {
            assert!(single_name(&wide(accepted)).is_ok(), "{accepted:?}");
        }
        assert!(single_name(&[0x78, 0xD800]).is_ok());
    }

    /// The fixed structures are read at their offsets, and a short one is
    /// an error.
    #[test]
    fn structures_are_read_at_their_offsets() {
        let mut tag = 0x10_u32.to_le_bytes().to_vec();
        tag.extend(0xA000_0003_u32.to_le_bytes());
        assert_eq!(attribute_tag(&tag).expect("read"), (0x10, 0xA000_0003));
        assert!(attribute_tag(&tag[..7]).is_err());

        let mut id = 0x0123_4567_89AB_CDEF_u64.to_le_bytes().to_vec();
        id.extend((1_u128 << 100 | 7).to_le_bytes());
        assert_eq!(
            id_info(&id).expect("read"),
            (0x0123_4567_89AB_CDEF, 1 << 100 | 7)
        );
        assert!(id_info(&id[..23]).is_err());

        let mut classic = vec![0_u8; BY_HANDLE_SIZE];
        classic[28..32].copy_from_slice(&0xBEEF_u32.to_le_bytes());
        classic[44..48].copy_from_slice(&3_u32.to_le_bytes());
        classic[48..52].copy_from_slice(&9_u32.to_le_bytes());
        assert_eq!(by_handle(&classic).expect("read"), (0xBEEF, (3 << 32) | 9));
        assert!(by_handle(&classic[..51]).is_err());

        // One link and no deletion pending; then pending; then no link left
        // (NTFS reports both while a deletion is pending).
        let mut standard = vec![0_u8; STANDARD_INFO_SIZE];
        standard[16..20].copy_from_slice(&1_u32.to_le_bytes());
        assert!(!delete_pending(&standard).expect("read"));
        standard[20] = 1;
        assert!(delete_pending(&standard).expect("read"));
        standard[20] = 0;
        standard[16..20].copy_from_slice(&0_u32.to_le_bytes());
        assert!(delete_pending(&standard).expect("read"));
        assert!(delete_pending(&standard[..20]).is_err());
        assert!(delete_pending(&standard[..19]).is_err());
    }

    /// A listing's buffer gives its names exactly, unpaired surrogates
    /// included, without "." and "..", each with its identifier where the
    /// class gives one; an empty buffer gives none; a chain or a name that
    /// runs past the buffer, or an identifier that does, is an error.
    #[test]
    fn listing_buffers_are_read_exactly() {
        let surrogate = [0x78, 0xD800];
        let dots = wide("x.");
        let raw = listing_buffer(&[&wide("."), &wide(".."), &surrogate, &dots], ID_BOTH_SHAPE);
        assert_eq!(
            directory_entries(&raw, ID_BOTH_SHAPE).expect("read"),
            vec![
                Listed {
                    name: surrogate.to_vec(),
                    id: Some(1002)
                },
                Listed {
                    name: dots.clone(),
                    id: Some(1003)
                },
            ]
        );
        let full = listing_buffer(&[&dots], FULL_SHAPE);
        assert_eq!(
            directory_entries(&full, FULL_SHAPE).expect("read"),
            listed(std::slice::from_ref(&dots), None)
        );
        assert_eq!(directory_entries(&[], FULL_SHAPE).expect("read"), []);
        // Too short for its head, a chain that points past the end, a name
        // longer than the buffer, a name of an odd number of bytes, offsets
        // that overflow, and an identifier past the end.
        assert!(directory_entries(&full[..50], FULL_SHAPE).is_err());
        let mut onward = full.clone();
        onward[..4].copy_from_slice(&4096_u32.to_le_bytes());
        assert!(directory_entries(&onward, FULL_SHAPE).is_err());
        let mut long = full.clone();
        long[60..64].copy_from_slice(&4096_u32.to_le_bytes());
        assert!(directory_entries(&long, FULL_SHAPE).is_err());
        let mut odd = full.clone();
        odd[60..64].copy_from_slice(&3_u32.to_le_bytes());
        assert!(directory_entries(&odd, FULL_SHAPE).is_err());
        assert!(chain(&full, 60, usize::MAX, LISTING).is_err());
        let mut endless = full.clone();
        endless[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(chain(&endless, 60, 68, LISTING).is_err());
        let late_id = Shape {
            name_offset: FULL_NAME_OFFSET,
            id_offset: Some(4096),
        };
        assert!(directory_entries(&full, late_id).is_err());
    }

    /// An answer that cannot be read says what it was, in the words of the
    /// Python package: a directory listing, a list of streams, or (a fixed
    /// structure) information.
    #[test]
    fn unreadable_answers_say_what_they_were() {
        let message = |error: io::Error| {
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            error.to_string()
        };
        assert_eq!(
            message(directory_entries(&[1, 2, 3], FULL_SHAPE).expect_err("a listing")),
            "the system returned a directory listing that cannot be read"
        );
        assert_eq!(
            message(named_streams(Ok(vec![0; 3])).expect_err("streams")),
            "the system returned a list of streams that cannot be read"
        );
        assert_eq!(
            message(attribute_tag(&[0; 7]).expect_err("a structure")),
            "the system returned information that cannot be read"
        );
    }

    /// A chain whose next offset would overflow the address space is an
    /// error, never a wrap.
    #[test]
    fn chains_never_wrap() {
        let mut raw = entry(u32::MAX, &wide("a"), 4, 24, 32);
        raw.resize(32, 0);
        // The first entry is read; the offset of the next overflows only on
        // 32-bit targets, and runs past the buffer everywhere.
        assert!(chain(&raw, 4, 24, STREAMS).is_err());
        assert!(u32_at(&raw, usize::MAX, INFORMATION).is_err());
        assert!(u64_at(&raw, usize::MAX, INFORMATION).is_err());
    }

    /// A listing restarts, continues to the end, and falls back to the
    /// older classes where the newer are unknown; the ends and failures of
    /// each step are reported as the system gave them.
    #[test]
    fn listings_restart_continue_and_fall_back() {
        let first = listing_buffer(&[&wide("a.temp")], ID_BOTH_SHAPE);
        let second = listing_buffer(&[&wide("b.temp")], ID_BOTH_SHAPE);
        let mut asked = Vec::new();
        let (entries, identified) = listing(|class| {
            asked.push(class);
            match asked.len() {
                1 => Ok(first.clone()),
                2 => Ok(second.clone()),
                _ => Err(failure(ERROR_NO_MORE_FILES)),
            }
        })
        .expect("listed");
        assert_eq!(
            entries,
            vec![
                Listed {
                    name: wide("a.temp"),
                    id: Some(1000)
                },
                Listed {
                    name: wide("b.temp"),
                    id: Some(1000)
                },
            ]
        );
        assert!(identified);
        assert_eq!(asked, [11, 10, 10]);

        // A file system without the identifier classes.
        let full = listing_buffer(&[&wide("c.temp")], FULL_SHAPE);
        let mut asked = Vec::new();
        let (entries, identified) = listing(|class| {
            asked.push(class);
            match class {
                FILE_ID_BOTH_DIRECTORY_RESTART_INFO => Err(failure(ERROR_INVALID_PARAMETER)),
                FILE_FULL_DIRECTORY_RESTART_INFO => Ok(full.clone()),
                _ => Err(failure(ERROR_NO_MORE_FILES)),
            }
        })
        .expect("listed");
        assert_eq!(entries, listed(&[wide("c.temp")], None));
        assert!(!identified);
        assert_eq!(asked, [11, 15, 14]);

        // An empty root of a FAT volume, either way, by each family.
        for code in [ERROR_NO_MORE_FILES, ERROR_FILE_NOT_FOUND] {
            let (entries, identified) = listing(|_| Err(failure(code))).expect("empty");
            assert!(entries.is_empty() && identified);
            let (entries, identified) = listing(|class| {
                if class == FILE_ID_BOTH_DIRECTORY_RESTART_INFO {
                    Err(failure(ERROR_NOT_SUPPORTED))
                } else {
                    Err(failure(code))
                }
            })
            .expect("empty");
            assert!(entries.is_empty() && !identified);
        }
        // No class at all.
        let none = listing(|_| Err(failure(ERROR_NOT_SUPPORTED))).expect_err("unsupported");
        assert_eq!(none.kind(), io::ErrorKind::Unsupported);
        // Failures of the first and of a later step, and a malformed buffer
        // at either.
        let denied = listing(|_| Err(failure(5))).expect_err("denied");
        assert_eq!(denied.raw_os_error(), Some(5));
        let mut calls = 0;
        let later = listing(|_| {
            calls += 1;
            if calls == 1 {
                Ok(first.clone())
            } else {
                Err(failure(6))
            }
        })
        .expect_err("a later failure");
        assert_eq!(later.raw_os_error(), Some(6));
        let bad = listing(|_| Ok(vec![1, 2, 3])).expect_err("malformed");
        assert_eq!(bad.kind(), io::ErrorKind::InvalidData);
        let mut calls = 0;
        let bad_later = listing(|_| {
            calls += 1;
            if calls == 1 {
                Ok(first.clone())
            } else {
                Ok(vec![1])
            }
        })
        .expect_err("malformed later");
        assert_eq!(bad_later.kind(), io::ErrorKind::InvalidData);
    }

    /// A remote device is told by its characteristics; on a share, a
    /// listing must identify its entries, and a name it identified must
    /// open the entry with that identifier. A volume is classic (a deletion
    /// waits for every handle) on a share, and wherever its file system
    /// does not say that it knows POSIX deletion, or does not answer.
    #[test]
    fn shares_hold_names_to_their_listings() {
        let mut device = 7_u32.to_le_bytes().to_vec();
        device.extend(0x10_u32.to_le_bytes());
        assert!(remote(&device).expect("read"));
        device[4..8].copy_from_slice(&0x0022_0020_u32.to_le_bytes());
        assert!(!remote(&device).expect("read"));
        assert!(remote(&device[..7]).is_err());

        let entries = [
            Listed {
                name: wide("a.temp"),
                id: Some(7),
            },
            Listed {
                name: wide("b.temp"),
                id: None,
            },
        ];
        assert!(identifiers(false, &entries).is_empty());
        let kept = identifiers(true, &entries);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept.get(&wide("a.temp")), Some(&7));

        assert!(require_identified(false, false).is_ok());
        assert!(require_identified(false, true).is_ok());
        assert!(require_identified(true, true).is_ok());
        let refused = require_identified(true, false).expect_err("unidentified");
        assert_eq!(refused.to_string(), UNIDENTIFIED);

        assert!(listed_matches(None, || panic!("not asked")).is_ok());
        assert!(listed_matches(Some(5), || Ok(5)).is_ok());
        let moved = listed_matches(Some(5), || Ok(6)).expect_err("moved");
        assert_eq!(moved.to_string(), MOVED);
        let unread =
            listed_matches(Some(5), || Err(io::Error::from_raw_os_error(5))).expect_err("unread");
        assert_eq!(unread.raw_os_error(), Some(5));
        // An identifier is compared in full: the high bits of a 128-bit
        // index are never ignored.
        assert!(listed_matches(Some(5), || Ok(5 | (1 << 64))).is_err());

        // FileFsAttributeInformation: NTFS on Windows 11 (0x03E7_2EFF, which
        // has FILE_SUPPORTS_POSIX_UNLINK_RENAME), and the same server's NTFS
        // through \\localhost\C$ (0x00C7_00FE, which has not).
        let attributes = |value: u32| {
            let mut raw = value.to_le_bytes().to_vec();
            raw.extend([0; 8]);
            Ok(raw)
        };
        assert!(!classic(false, attributes(0x03E7_2EFF)));
        assert!(classic(false, attributes(0x00C7_00FE)));
        assert!(classic(true, attributes(0x03E7_2EFF)));
        assert!(classic(false, Err(failure(ERROR_INVALID_PARAMETER))));
        assert!(classic(false, Ok(vec![0xFF, 0x04])));
    }

    /// A final path is asked for again with the capacity it needs, and
    /// loses its verbatim prefix only.
    #[test]
    fn final_paths_are_read_whole() {
        let path = wide(r"\\?\C:\x");
        let mut asked = Vec::new();
        let read = final_path(|capacity| {
            asked.push(capacity);
            let mut buffer = path.clone();
            buffer.resize(capacity, 0);
            Ok((path.len(), buffer))
        });
        assert_eq!(read, Some(path.clone()));
        assert_eq!(asked, [512]);

        let long = vec![0x61; 700];
        let mut asked = Vec::new();
        let read = final_path(|capacity| {
            asked.push(capacity);
            if capacity <= long.len() {
                Ok((long.len() + 1, vec![0; capacity]))
            } else {
                Ok((long.len(), long.clone()))
            }
        });
        assert_eq!(read, Some(long.clone()));
        assert_eq!(asked, [512, 701]);

        assert_eq!(final_path(|_| Err(failure(3))), None);
        assert_eq!(final_path(|capacity| Ok((capacity + 1, Vec::new()))), None);

        assert_eq!(without_verbatim(&wide(r"\\?\C:\x\y.")), wide(r"C:\x\y."));
        assert_eq!(
            without_verbatim(&wide(r"\\?\UNC\server\share\x")),
            wide(r"\\server\share\x")
        );
        assert_eq!(without_verbatim(&wide(r"C:\x")), wide(r"C:\x"));
    }

    /// Identities come from `FileIdInfo`, or, where it is unknown, from
    /// `GetFileInformationByHandle`; any other failure is reported.
    #[test]
    fn identities_fall_back_only_where_unsupported() {
        let mut id = 5_u64.to_le_bytes().to_vec();
        id.extend(6_u128.to_le_bytes());
        assert_eq!(
            identity(Ok(id), || panic!("not asked")).expect("read"),
            (5, 6)
        );
        let mut classic = vec![0_u8; BY_HANDLE_SIZE];
        classic[28..32].copy_from_slice(&7_u32.to_le_bytes());
        classic[48..52].copy_from_slice(&8_u32.to_le_bytes());
        assert_eq!(
            identity(Err(failure(ERROR_INVALID_PARAMETER)), || Ok(classic)).expect("read"),
            (7, 8)
        );
        let denied = identity(Err(failure(5)), || panic!("not asked")).expect_err("denied");
        assert_eq!(denied.raw_os_error(), Some(5));
        let both = identity(Err(failure(ERROR_NOT_SUPPORTED)), || Err(failure(6)))
            .expect_err("both failed");
        assert_eq!(both.raw_os_error(), Some(6));
    }

    /// Named streams are any but `::$DATA`; no stream at all, or a file
    /// system without streams, is none; an overflowing answer is many.
    #[test]
    fn named_streams_are_told_apart() {
        /// A buffer of stream entries named `names`.
        fn streams(names: &[&str]) -> Vec<u8> {
            let mut raw = Vec::new();
            for (index, name) in names.iter().enumerate() {
                let units = wide(name);
                let size = (STREAM_NAME_OFFSET + units.len() * 2).next_multiple_of(8);
                let following = if index + 1 == names.len() {
                    0
                } else {
                    u32::try_from(size).expect("small")
                };
                let mut one = entry(
                    following,
                    &units,
                    STREAM_NAME_LENGTH_OFFSET,
                    STREAM_NAME_OFFSET,
                    size,
                );
                one.resize(size, 0);
                raw.extend(one);
            }
            raw
        }
        assert!(!named_streams(Ok(streams(&["::$DATA"]))).expect("read"));
        assert!(named_streams(Ok(streams(&["::$DATA", ":s:$DATA"]))).expect("read"));
        assert!(named_streams(Ok(streams(&[":notes.txt:$DATA"]))).expect("read"));
        assert!(!named_streams(Ok(Vec::new())).expect("read"));
        assert!(!named_streams(Err(failure(ERROR_HANDLE_EOF))).expect("none"));
        assert!(!named_streams(Err(failure(ERROR_INVALID_PARAMETER))).expect("none"));
        assert!(named_streams(Err(failure(ERROR_MORE_DATA))).expect("many"));
        assert!(named_streams(Err(failure(5))).is_err());
        assert!(named_streams(Ok(vec![0; 3])).is_err());
        assert!(refuse_streams(false).is_ok());
        let refused = refuse_streams(true).expect_err("refused");
        assert!(
            refused.to_string().contains("named data streams"),
            "{refused}"
        );
    }

    /// The disposition asks for POSIX semantics, falls back to the classic
    /// one only where the class or the flag is unknown, and never after a
    /// refusal; on a volume known to be classic it asks the classic one at
    /// once. It says which took effect.
    #[test]
    fn dispositions_fall_back_only_where_unsupported() {
        let posix = Staged::new(vec![Answer::Done]);
        assert_eq!(dispose(&posix, false).expect("disposed"), Semantics::Posix);
        assert_eq!(posix.asked(), [(64, 3)]);

        let fallback = Staged::new(vec![
            Answer::Failed(failure(ERROR_INVALID_PARAMETER)),
            Answer::Done,
        ]);
        assert_eq!(
            dispose(&fallback, false).expect("disposed classically"),
            Semantics::Classic
        );
        assert_eq!(fallback.asked(), [(64, 3), (13, 1)]);

        let known = Staged::new(vec![Answer::Done]);
        assert_eq!(
            dispose(&known, true).expect("classic at once"),
            Semantics::Classic
        );
        assert_eq!(known.asked(), [(13, 1)]);

        for refusal in [5, 32, 145] {
            let refused = Staged::new(vec![Answer::Failed(failure(refusal))]);
            let error = dispose(&refused, false).expect_err("refused");
            assert_eq!(error.raw_os_error(), Some(refusal.cast_signed()));
            assert_eq!(
                refused.asked().len(),
                1,
                "{refusal}: no fallback after a refusal"
            );
        }
        let classic = Staged::new(vec![
            Answer::Failed(failure(ERROR_NOT_SUPPORTED)),
            Answer::Failed(failure(5)),
        ]);
        let error = dispose(&classic, false).expect_err("refused classically");
        assert_eq!(error.raw_os_error(), Some(5));
        // No thread to make the call: the error stands.
        let unstarted = Staged::new(vec![Answer::NoThread]);
        assert!(dispose(&unstarted, false).is_err());
    }

    /// A deletion is proven only by the mark the system set (or the last
    /// name gone); a folder accepted and not marked is taken for one that is
    /// not empty, as the Python package takes it, so that the walk looks
    /// again.
    #[test]
    fn deletions_must_be_proven() {
        let mut standard = vec![0_u8; STANDARD_INFO_SIZE];
        standard[16..20].copy_from_slice(&1_u32.to_le_bytes());
        let unmarked = proven_pending(Ok(standard.clone())).expect_err("unmarked");
        assert_eq!(unmarked.kind(), io::ErrorKind::DirectoryNotEmpty);
        assert_eq!(unmarked.to_string(), UNMARKED);
        standard[20] = 1;
        assert!(proven_pending(Ok(standard)).is_ok());
        assert_eq!(
            proven_pending(Err(failure(5)))
                .expect_err("unread")
                .raw_os_error(),
            Some(5)
        );
    }

    /// After a deletion, what holds the name decides: nothing is success;
    /// an entry still marked for deletion has not gone yet, and is not
    /// counted (`NotFound`, carrying its refusal); another object means the
    /// one deleted went; the same directory was kept, as one not empty, and
    /// the same file as kept; any other failure, access denied included,
    /// proves nothing.
    #[test]
    fn removals_are_judged_by_what_holds_the_name() {
        let deleted = Identity {
            device: Some(7),
            inode: Some(42),
        };
        for directory in [true, false] {
            assert!(
                after_removal(
                    Err(io::Error::from(io::ErrorKind::NotFound)),
                    deleted,
                    directory
                )
                .is_ok()
            );
            let pending = Failure::native(STATUS_DELETE_PENDING.cast_signed(), 5).into_error();
            let lingers = after_removal(Err(pending), deleted, directory).expect_err("lingers");
            assert_eq!(lingers.kind(), io::ErrorKind::NotFound);
            assert!(refusal(&lingers).is_some());
            let denied = after_removal(
                Err(io::Error::from(io::ErrorKind::PermissionDenied)),
                deleted,
                directory,
            )
            .expect_err("not proven");
            assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
            let other = Identity {
                inode: Some(43),
                ..deleted
            };
            assert!(after_removal(Ok(other), deleted, directory).is_ok());
        }
        let kept = after_removal(Ok(deleted), deleted, true).expect_err("kept");
        assert_eq!(kept.kind(), io::ErrorKind::DirectoryNotEmpty);
        let kept = after_removal(Ok(deleted), deleted, false).expect_err("kept");
        assert_eq!(kept.to_string(), KEPT);
    }

    /// Kinds are decided as the standard library decides them, and the
    /// types of objects that are not on a disk are told apart.
    #[test]
    fn kinds_are_decided_in_order() {
        const ARCHIVE: u32 = 0x20;
        const SYMLINK_TAG: u32 = 0xA000_000C;
        const MOUNT_POINT_TAG: u32 = 0xA000_0003;
        const CLOUD_TAG: u32 = 0x9000_001A;
        let cases = [
            (
                (
                    FILE_ATTRIBUTE_REPARSE_POINT | ARCHIVE,
                    SYMLINK_TAG,
                    FILE_TYPE_DISK,
                ),
                FileKind::Symlink,
            ),
            (
                (
                    FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY,
                    MOUNT_POINT_TAG,
                    FILE_TYPE_DISK,
                ),
                FileKind::Symlink,
            ),
            (
                (
                    FILE_ATTRIBUTE_REPARSE_POINT | ARCHIVE,
                    CLOUD_TAG,
                    FILE_TYPE_DISK,
                ),
                FileKind::ReparsePoint,
            ),
            (
                (FILE_ATTRIBUTE_DIRECTORY, 0, FILE_TYPE_DISK),
                FileKind::Directory,
            ),
            ((ARCHIVE, 0, FILE_TYPE_DISK), FileKind::RegularFile),
            // A tag without the reparse attribute means nothing.
            (
                (ARCHIVE, SYMLINK_TAG, FILE_TYPE_DISK),
                FileKind::RegularFile,
            ),
            ((0, 0, FILE_TYPE_CHAR), FileKind::CharDevice),
            ((0, 0, FILE_TYPE_PIPE), FileKind::Fifo),
            ((0, 0, 0), FileKind::Other),
            // The order of the decisions, the Python package's too (finding
            // TP11 of the final review): a directory before the type.
            (
                (FILE_ATTRIBUTE_DIRECTORY, 0, FILE_TYPE_CHAR),
                FileKind::Directory,
            ),
            ((FILE_ATTRIBUTE_DIRECTORY, 0, 0), FileKind::Directory),
        ];
        for ((attributes, tag, file_type), kind) in cases {
            assert_eq!(
                entry_kind(attributes, tag, file_type),
                kind,
                "{attributes:#x} {tag:#x} {file_type}"
            );
        }
    }

    /// The metadata of an entry makes a read-only file or folder immutable;
    /// that of an open directory never does; a link is never immutable.
    #[test]
    fn metadata_follows_the_attributes() {
        let examined = Examined {
            kind: FileKind::RegularFile,
            attributes: FILE_ATTRIBUTE_READONLY,
            device: 3,
            inode: 1 << 90,
            newest: None,
            modified: None,
        };
        let meta = entry_meta(&examined);
        assert!(meta.immutable);
        assert_eq!(
            (meta.device, meta.inode, meta.mount, meta.owner, meta.sticky),
            (Some(3), Some(1 << 90), None, None, false)
        );
        assert!(!directory_meta(&examined).immutable);
        let link = Examined {
            kind: FileKind::Symlink,
            ..examined
        };
        assert!(!entry_meta(&link).immutable);
        let writable = Examined {
            attributes: 0,
            ..examined
        };
        assert!(!entry_meta(&writable).immutable);
        assert_eq!(meta.identity(), examined.identity());
    }

    /// The times of a `FILE_BASIC_INFO`: 0 and negative values name no
    /// time; the newest of creation, last write and change decides, and
    /// never the last access; a structure too short cannot be read; a file
    /// whose newest time changed since it was examined stays.
    #[test]
    fn basic_information_gives_the_newest_time() {
        assert_eq!(file_time(0), None);
        assert_eq!(file_time(-1), None);
        let epoch = i64::try_from(FILETIME_UNIX_EPOCH).expect("fits");
        assert_eq!(file_time(epoch), Some(UNIX_EPOCH));
        assert_eq!(
            file_time(epoch + 10_000_000),
            Some(UNIX_EPOCH + Duration::from_secs(1))
        );
        assert_eq!(
            file_time(epoch - 10_000_000),
            Some(UNIX_EPOCH - Duration::from_secs(1))
        );
        let info = |times: [i64; 4]| {
            let mut raw = Vec::new();
            for time in times {
                raw.extend_from_slice(&time.to_le_bytes());
            }
            raw.extend_from_slice(&[0; 8]);
            raw
        };
        let second = |seconds: i64| epoch + seconds * 10_000_000;
        // Creation, access, write, change: the access time never decides.
        let raw = info([second(1), second(99), second(3), second(2)]);
        assert_eq!(raw.len(), BASIC_INFO_SIZE);
        assert_eq!(
            basic_newest(&raw).expect("readable"),
            Some(UNIX_EPOCH + Duration::from_secs(3))
        );
        // A file system without a change time (FAT): 0 is no time.
        let raw = info([second(5), second(99), second(3), 0]);
        assert_eq!(
            basic_newest(&raw).expect("readable"),
            Some(UNIX_EPOCH + Duration::from_secs(5))
        );
        assert_eq!(basic_newest(&info([0; 4])).expect("readable"), None);
        assert!(basic_newest(&[0; 20]).is_err());
        // The last write time alone, from which an age is reckoned
        // (decision 15): neither the creation nor the change time.
        let raw = info([second(9), second(99), second(3), second(8)]);
        assert_eq!(
            basic_modified(&raw).expect("readable"),
            Some(UNIX_EPOCH + Duration::from_secs(3))
        );
        assert_eq!(basic_modified(&info([0; 4])).expect("readable"), None);
        assert!(basic_modified(&[0; 20]).is_err());
        let examined = Examined {
            kind: FileKind::RegularFile,
            attributes: 0,
            device: 1,
            inode: 2,
            newest: Some(UNIX_EPOCH + Duration::from_secs(3)),
            modified: Some(UNIX_EPOCH + Duration::from_secs(3)),
        };
        assert!(unchanged(&examined, examined.newest).is_ok());
        let changed = unchanged(&examined, Some(UNIX_EPOCH)).expect_err("changed");
        assert_eq!(changed.to_string(), CHANGED);
        // No time known, by the walk or through the deleting handle: nothing
        // shows the file unchanged, and it stays, in words of its own
        // (finding F7).
        let unknown = unchanged(&examined, None).expect_err("no time judged");
        assert_eq!(unknown.to_string(), UNTIMED);
        let timeless = Examined {
            newest: None,
            ..examined
        };
        for judged in [None, examined.newest] {
            let untimed = unchanged(&timeless, judged).expect_err("no time read");
            assert_eq!(untimed.to_string(), UNTIMED);
        }
        assert_eq!(entry_meta(&examined).newest, examined.newest);
    }

    /// An object opened for deletion must be plain, of the kind wanted, and
    /// of the identity expected where that is known.
    #[test]
    fn deletions_verify_what_they_opened() {
        let file = Examined {
            kind: FileKind::RegularFile,
            attributes: 0,
            device: 1,
            inode: 2,
            newest: None,
            modified: None,
        };
        assert!(verified(&file, FileKind::RegularFile, file.identity()).is_ok());
        assert!(verified(&file, FileKind::RegularFile, Identity::UNKNOWN).is_ok());
        let moved = Identity {
            device: Some(1),
            inode: Some(3),
        };
        let error = verified(&file, FileKind::RegularFile, moved).expect_err("moved");
        assert_eq!(error.to_string(), MOVED);
        let directory =
            verified(&file, FileKind::Directory, Identity::UNKNOWN).expect_err("a file");
        assert_eq!(directory.kind(), io::ErrorKind::NotADirectory);
        let junction = Examined {
            kind: FileKind::Symlink,
            ..file
        };
        let plain_directory =
            verified(&junction, FileKind::Directory, Identity::UNKNOWN).expect_err("a link");
        assert!(
            plain_directory.to_string().contains("plain directory"),
            "{plain_directory}"
        );
        let plain_file =
            verified(&junction, FileKind::RegularFile, Identity::UNKNOWN).expect_err("a link");
        assert_eq!(
            plain_file.to_string(),
            "it is not a plain file: it is a junction, a link or another reparse point, which is never entered or removed"
        );
        // A folder that is not plain, met to be walked, is refused in the
        // words of its deletion's refusal (and of the Python package).
        let entered = not_entered();
        assert_eq!(entered.kind(), io::ErrorKind::NotADirectory);
        assert_eq!(entered.to_string(), plain_directory.to_string());
        assert_eq!(
            entered.to_string(),
            "it is not a plain directory: it is a junction, a link or another reparse point, which is never entered or removed"
        );
    }

    /// A listing whose class gives identifiers, but that gives 0 for an
    /// entry (a file system without 64-bit file identifiers, which MS-FSCC
    /// has report 0), identifies nothing: on a share it is refused, as the
    /// Python package refuses it (finding TP3 of the final review). An empty
    /// listing identifies all it has.
    #[test]
    fn listings_with_zero_identifiers_identify_nothing() {
        let mut zeros = listing_buffer(&[&wide("a.temp")], ID_BOTH_SHAPE);
        zeros[ID_BOTH_FILE_ID_OFFSET..ID_BOTH_FILE_ID_OFFSET + 8].copy_from_slice(&[0; 8]);
        let mut calls = 0;
        let (entries, identified) = listing(|_| {
            calls += 1;
            if calls == 1 {
                Ok(zeros.clone())
            } else {
                Err(failure(ERROR_NO_MORE_FILES))
            }
        })
        .expect("listed");
        assert_eq!(entries, listed(&[wide("a.temp")], Some(0)));
        assert!(!identified);
        assert!(require_identified(true, identified).is_err());
        let (none, identified) = listing(|_| Err(failure(ERROR_NO_MORE_FILES))).expect("empty");
        assert!(none.is_empty() && identified);
    }

    /// A disposition that another program's oplock held, cancelled after
    /// the limits, is judged by what the system says of the entry: marked,
    /// it took effect; not marked, it is refused as held by another program
    /// that did not let go (never counted); one that a second of cancelling
    /// did not end is unanswered, neither refused nor counted. A failure to
    /// read the mark is an error.
    #[test]
    fn dispositions_cancelled_are_judged_by_the_system() {
        let cancelled = Answer::Failed(Failure::native(STATUS_CANCELLED.cast_signed(), 995));
        let late = Staged::new(vec![cancelled]).marked(Some(true));
        assert_eq!(
            dispose(&late, false).expect("it took effect"),
            Semantics::Posix
        );
        let held = Staged::new(vec![cancelled]).marked(Some(false));
        let refused = dispose(&held, false).expect_err("held");
        assert_eq!(refused.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(refused.to_string(), WAITED);
        assert_eq!(held.asked().len(), 1, "never retried classically");
        let unread = Staged::new(vec![cancelled]).marked(None);
        assert!(dispose(&unread, false).is_err());
        let stuck = Staged::new(vec![Answer::Abandoned]);
        let unanswered = dispose(&stuck, false).expect_err("abandoned");
        assert_eq!(unanswered.kind(), io::ErrorKind::TimedOut);
        assert_eq!(unanswered.to_string(), UNANSWERED);
    }

    /// A disposition that the system refuses with `STATUS_CANNOT_DELETE`
    /// says why, in its own words: a file that a running program has loaded
    /// as an image, which the check no longer foresees (it would have to ask
    /// the system to delete the file to learn it, and the check changes
    /// nothing), is met here, in the removal, and refused with [`LOADED`]
    /// (`ExecutableFileBusy`), so that the walk stops part-way with that
    /// refusal; a read-only object, told apart by its attributes, read
    /// through the deleting handle, with [`READ_ONLY`]. Both through the
    /// extended class and through the classic one; a reading of the
    /// attributes that fails is reported as its own error, and every other
    /// refusal keeps its code (here access denied, which says nothing of an
    /// image).
    #[test]
    fn dispositions_refused_by_loaded_images_say_so() {
        let image = Failure::native(STATUS_CANNOT_DELETE.cast_signed(), 5);
        for classic in [false, true] {
            let loaded = Staged::new(vec![Answer::Failed(image)]);
            let refused = dispose(&loaded, classic).expect_err("loaded");
            assert_eq!(refused.kind(), io::ErrorKind::ExecutableFileBusy);
            assert_eq!(refused.to_string(), LOADED);
            assert_eq!(refusal(&refused).map(|found| found.reason), Some(LOADED));
            assert_eq!(loaded.asked().len(), 1, "never retried");

            let read_only =
                Staged::new(vec![Answer::Failed(image)]).attributes(Some(FILE_ATTRIBUTE_READONLY));
            let refused = dispose(&read_only, classic).expect_err("read-only");
            assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(refused.to_string(), READ_ONLY);

            let unread = Staged::new(vec![Answer::Failed(image)]).attributes(None);
            let error = dispose(&unread, classic).expect_err("unread");
            assert_eq!(error.raw_os_error(), Some(6));
        }
        // The classic disposition, after a class the file system does not
        // know, says so too.
        let fallback = Staged::new(vec![
            Answer::Failed(failure(ERROR_INVALID_PARAMETER)),
            Answer::Failed(image),
        ]);
        assert_eq!(
            dispose(&fallback, false)
                .expect_err("loaded, classically")
                .to_string(),
            LOADED
        );
        assert_eq!(fallback.asked(), [(64, 3), (13, 1)]);
        // A plain denial is no image.
        let denied = Staged::new(vec![Answer::Failed(Failure::native(
            0xC000_0022_u32.cast_signed(),
            5,
        ))]);
        let error = dispose(&denied, false).expect_err("denied");
        assert_eq!(error.raw_os_error(), Some(5));
        assert!(refusal(&error).is_none());
    }

    /// On a classic volume, a sharing violation of the check's last open
    /// (which shares nothing) means another program holds the file, which
    /// would linger: refused, in its own words; anything else is no refusal.
    #[test]
    fn lingering_files_are_refused() {
        assert!(lingering(Ok(())).is_ok());
        for code in [32, 33] {
            let refused = lingering(Err(io::Error::from_raw_os_error(code))).expect_err("held");
            assert_eq!(refused.kind(), io::ErrorKind::ResourceBusy);
            assert_eq!(refused.to_string(), LINGERING);
        }
        assert!(lingering(Err(io::Error::from(io::ErrorKind::IsADirectory))).is_ok());
        assert!(lingering(Err(io::Error::from_raw_os_error(5))).is_ok());
    }

    /// The limits of a local volume and of a network share, as the Python
    /// package's: a tenth of a second, then a cancellation every hundredth,
    /// abandoned after a second of pauses, locally; five seconds, then a
    /// cancellation every tenth, abandoned after ten seconds of pauses, on a
    /// share, where every call is a round trip to a server (finding R2 of
    /// the focused review of 1st December 2026).
    #[test]
    fn limits_allow_a_server_its_round_trips() {
        assert_eq!(
            LIMITS,
            Limits {
                wait: Duration::from_millis(100),
                pause: Duration::from_millis(10),
                give_up: Duration::from_secs(1),
            }
        );
        assert_eq!(
            REMOTE_LIMITS,
            Limits {
                wait: Duration::from_secs(5),
                pause: Duration::from_millis(100),
                give_up: Duration::from_secs(10),
            }
        );
        assert_eq!(limits(false), LIMITS);
        assert_eq!(limits(true), REMOTE_LIMITS);
        // A hundred cancellations at most either way before a call is
        // abandoned.
        for chosen in [LIMITS, REMOTE_LIMITS] {
            assert_eq!(chosen.give_up.as_millis() / chosen.pause.as_millis(), 100);
        }
    }

    /// A waiter's thread answers a call at once without a cancellation;
    /// cancels a call that waits until the waiter's thread is cancelled
    /// (an oplock's wait), and takes its answer; abandons a call that no
    /// cancellation ends, after the limits; and abandons every call of a
    /// thread that has died. Limits shorter than the removal's keep the
    /// test short where a call is to be cancelled or abandoned; a call that
    /// is to answer at once is given limits that a loaded computer never
    /// reaches (on the Windows guest, with every test running at once, a
    /// thread took more than 30 milliseconds to make a call that returns
    /// at once), so that the test proves the answer, not the scheduler. The
    /// give-up of the call that is abandoned is 400 milliseconds, so that a
    /// pause stretched by a loaded virtual machine still leaves room for a
    /// second cancellation.
    #[test]
    fn waiters_answer_cancel_and_abandon() {
        let limits = Limits {
            wait: Duration::from_millis(30),
            pause: Duration::from_millis(5),
            give_up: Duration::from_millis(400),
        };
        let patient = Limits {
            wait: Duration::from_secs(30),
            pause: Duration::from_millis(5),
            give_up: Duration::from_secs(30),
        };
        let waiter = Waiter::<u32>::start().expect("a thread");
        let mut cancels = 0;
        assert_eq!(
            waiter.run(Box::new(|| 7), patient, |_| cancels += 1),
            Waited::Answered(7)
        );
        assert_eq!(cancels, 0);
        // A call that waits until it is cancelled.
        let (wake, wait) = mpsc::channel::<()>();
        let started = Instant::now();
        let answered = waiter.run(
            Box::new(move || {
                wait.recv_timeout(Duration::from_secs(30))
                    .map_or(0, |()| 995)
            }),
            limits,
            |thread| {
                assert_eq!(thread.thread().name(), Some("jetsam-waiter"));
                cancels += 1;
                wake.send(()).expect("the call is waiting");
            },
        );
        assert_eq!(answered, Waited::Answered(995));
        // Once, or more if the call's thread is slow to take its wake-up:
        // a cancellation that reaches no wait cancels nothing.
        assert!(cancels >= 1, "{cancels}");
        assert!(started.elapsed() >= limits.wait);
        // The waiter serves the next call.
        assert_eq!(
            waiter.run(Box::new(|| 8), patient, |_| ()),
            Waited::Answered(8)
        );
        // A call that no cancellation ends: abandoned, after the wait and a
        // give-up's worth of pauses, one after each cancellation; the waiter
        // is never used again, and its thread ends once the call returns.
        let (release, stuck) = mpsc::channel::<()>();
        let started = Instant::now();
        let mut cancels = 0;
        let abandoned = waiter.run(
            Box::new(move || {
                let _released = stuck.recv();
                1
            }),
            limits,
            |_| cancels += 1,
        );
        assert_eq!(abandoned, Waited::Abandoned);
        assert!(started.elapsed() >= limits.wait + limits.give_up);
        // One cancellation before each pause, until the pauses add up to
        // the give-up: eighty at most, fewer where they ran long.
        assert!((2..=80).contains(&cancels), "{cancels}");
        drop(waiter);
        drop(release);
        // A thread that has died answers nothing: its call is abandoned at
        // once, and so is every later one, which nothing receives.
        let dead = Waiter::<u32>::start().expect("a thread");
        assert_eq!(
            dead.run(
                Box::new(|| std::panic::resume_unwind(Box::new("the call failed"))),
                limits,
                |_| ()
            ),
            Waited::Abandoned
        );
        assert_eq!(dead.run(Box::new(|| 9), limits, |_| ()), Waited::Abandoned);
        // With no give-up at all, a call that does not answer in its wait is
        // abandoned at once, without a cancellation.
        let eager = Limits {
            give_up: Duration::ZERO,
            ..limits
        };
        let waiter = Waiter::<u32>::start().expect("a thread");
        let (release, stuck) = mpsc::channel::<()>();
        let job: Job<u32> = Box::new(move || {
            let _released = stuck.recv();
            2
        });
        // The cancellation, never made, on the line of the call (a line
        // of its own would be a line that no test runs).
        let mut cancels = 0;
        let abandoned = waiter.run(job, eager, |_| cancels += 1);
        assert_eq!((abandoned, cancels), (Waited::Abandoned, 0));
        drop(release);
    }

    /// Finding R2 of the focused review of 1st December 2026: over a network
    /// share `CancelSynchronousIo` does not return until the server has
    /// answered the call it cancels, which may take seconds; the time spent
    /// inside a cancellation is not counted towards the give-up, so a call
    /// whose answer comes a little after its cancellation has returned (its
    /// thread held up by a loaded scheduler) is taken with its answer, never
    /// abandoned, nor reported as unanswered. Here the first cancellation
    /// takes twice the give-up, and the call answers 200 milliseconds after
    /// that cancellation has returned (it waits to be told so): at least
    /// one pause has then gone by without an answer, at which a give-up
    /// counted from the first cancellation, as it was before, abandoned the
    /// call. The give-up of a second leaves 800 milliseconds of pauses
    /// before it, a margin that a loaded virtual machine keeps.
    #[test]
    fn waiters_never_count_the_time_inside_a_cancellation() {
        let limits = Limits {
            wait: Duration::from_millis(10),
            pause: Duration::from_millis(5),
            give_up: Duration::from_secs(1),
        };
        let blocked = Duration::from_secs(2);
        let waiter = Waiter::<u32>::start().expect("a thread");
        let (returned, cancelled) = mpsc::channel::<()>();
        let started = Instant::now();
        let mut cancels = 0;
        let answered = waiter.run(
            Box::new(move || {
                cancelled
                    .recv_timeout(Duration::from_secs(30))
                    .expect("the first cancellation returned");
                // The call answers a little after the cancellation returns.
                thread::sleep(Duration::from_millis(200));
                995
            }),
            limits,
            |_| {
                cancels += 1;
                if cancels == 1 {
                    // A server that answers the cancellation late.
                    thread::sleep(blocked);
                    let _sent = returned.send(());
                }
            },
        );
        assert_eq!(answered, Waited::Answered(995));
        assert!(started.elapsed() >= blocked);
        assert!(
            cancels >= 2,
            "{cancels}: a pause went by after the cancellation"
        );
    }

    /// The process keeps one waiter, started at its first call and used for
    /// every call after it, until one call is abandoned: that waiter is
    /// dropped, and the next call starts another.
    #[test]
    fn waiters_are_kept_and_replaced() {
        // Short limits for the call that is to be abandoned; limits that a
        // loaded computer never reaches for the calls that are to answer.
        let limits = Limits {
            wait: Duration::from_millis(20),
            pause: Duration::from_millis(5),
            give_up: Duration::from_millis(200),
        };
        let patient = Limits {
            wait: Duration::from_secs(30),
            pause: Duration::from_millis(5),
            give_up: Duration::from_secs(30),
        };
        let slot: Mutex<Option<Waiter<u32>>> = Mutex::new(None);
        let thread_of = |slot: &Mutex<Option<Waiter<u32>>>| {
            slot.lock()
                .expect("the slot")
                .as_ref()
                .map(|waiter| waiter.thread.thread().id())
        };
        let answered = with_waiter(&slot, Box::new(|| 1), patient, |_| ()).expect("started");
        assert_eq!(answered, Waited::Answered(1));
        let first = thread_of(&slot).expect("kept");
        assert_eq!(
            with_waiter(&slot, Box::new(|| 2), patient, |_| ()).expect("kept"),
            Waited::Answered(2)
        );
        assert_eq!(thread_of(&slot), Some(first));
        let (release, stuck) = mpsc::channel::<()>();
        let abandoned = with_waiter(
            &slot,
            Box::new(move || {
                let _released = stuck.recv();
                3
            }),
            limits,
            |_| (),
        )
        .expect("run");
        assert_eq!(abandoned, Waited::Abandoned);
        assert_eq!(thread_of(&slot), None);
        drop(release);
        assert_eq!(
            with_waiter(&slot, Box::new(|| 4), patient, |_| ()).expect("another"),
            Waited::Answered(4)
        );
        assert_ne!(thread_of(&slot), Some(first));
    }
}
