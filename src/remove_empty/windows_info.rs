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

use std::collections::HashMap;
use std::io;
use std::time::Duration;

use super::backend::{Identity, MOVED, Meta};
use crate::is_junk::{FileKind, windows_kind};

// --- Access rights (winnt.h) --------------------------------------------------

/// `FILE_LIST_DIRECTORY`: the right to list a directory (for a file, the
/// right to read its data, which is why no file is ever opened with it).
pub(crate) const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
/// `FILE_READ_ATTRIBUTES`: the right to read an object's attributes, which
/// a folder's `FILE_LIST_DIRECTORY` grants for its entries.
pub(crate) const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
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

// --- Options of NtOpenFile (ntifs.h) and attributes of the name ---------------

/// `FILE_DIRECTORY_FILE`: the object must be a directory.
pub(crate) const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
/// `FILE_SYNCHRONOUS_IO_NONALERT`: all I/O on the handle is synchronous.
pub(crate) const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
/// `FILE_NON_DIRECTORY_FILE`: the object must not be a directory.
pub(crate) const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
/// `FILE_COMPLETE_IF_OPLOCKED`: an open that breaks another program's
/// opportunistic lock completes at once (`STATUS_OPLOCK_BREAK_IN_PROGRESS`,
/// a success) rather than waiting, for as long as that program pleases, for
/// it to acknowledge the break (finding RS3 of the review of the Windows
/// engines). Passed on every open that asks for `DELETE` (see
/// [`open_options`]).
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
/// The size of a `FILE_ID_INFO`.
pub(crate) const ID_INFO_SIZE: usize = 24;
/// The size of a `FILE_STANDARD_INFO`.
pub(crate) const STANDARD_INFO_SIZE: usize = 24;
/// The size of a `BY_HANDLE_FILE_INFORMATION`.
pub(crate) const BY_HANDLE_SIZE: usize = 52;
/// The size of a `FILE_FS_DEVICE_INFORMATION`.
pub(crate) const DEVICE_INFO_SIZE: usize = 8;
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

/// How many further attempts an open that asks for `DELETE` makes after it
/// was refused with a sharing or a lock violation (see [`retrying`]).
pub(crate) const HELD_OPEN_RETRIES: usize = 5;
/// How long an open that asks for `DELETE` waits before each further
/// attempt (see [`retrying`]): with [`HELD_OPEN_RETRIES`], about 100
/// milliseconds in all.
pub(crate) const HELD_OPEN_PAUSE: Duration = Duration::from_millis(20);

// --- Error codes (winerror.h) and statuses (ntstatus.h) -------------------------

/// `ERROR_INVALID_FUNCTION`.
pub(crate) const ERROR_INVALID_FUNCTION: u32 = 1;
/// `ERROR_FILE_NOT_FOUND`.
pub(crate) const ERROR_FILE_NOT_FOUND: u32 = 2;
/// `ERROR_NO_MORE_FILES`: the end of a listing.
pub(crate) const ERROR_NO_MORE_FILES: u32 = 18;
/// `ERROR_SHARING_VIOLATION`: another handle's sharing forbids the open.
pub(crate) const ERROR_SHARING_VIOLATION: u32 = 32;
/// `ERROR_LOCK_VIOLATION`: another process has locked a part of the file.
pub(crate) const ERROR_LOCK_VIOLATION: u32 = 33;
/// `ERROR_HANDLE_EOF`: what `FileStreamInfo` reports for an object with no
/// stream at all (a directory without named streams).
pub(crate) const ERROR_HANDLE_EOF: u32 = 38;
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
    /// (`ERROR_ACCESS_DENIED`) would lose: an object that someone else is
    /// deleting, or has deleted, while it was open is one that has gone
    /// (`NotFound`, which the walk skips and never counts as removed by
    /// this removal; finding PC1 of the review of the Windows engines); a
    /// directory met by an open that excludes directories is `IsADirectory`,
    /// as the POSIX `unlinkat` reports `EISDIR`. Every other failure keeps
    /// its Windows error code, which the standard library turns into the
    /// right kind (`ERROR_ACCESS_DENIED` is `PermissionDenied`,
    /// `ERROR_DIR_NOT_EMPTY` `DirectoryNotEmpty`) and which the check reads
    /// for sharing violations.
    pub(crate) fn into_error(self) -> io::Error {
        match self.status {
            Some(STATUS_DELETE_PENDING | STATUS_FILE_DELETED) => io::Error::new(
                io::ErrorKind::NotFound,
                "it is being deleted, or has been, by another program",
            ),
            Some(STATUS_FILE_IS_A_DIRECTORY) => {
                io::Error::new(io::ErrorKind::IsADirectory, "it is a directory")
            }
            // Every Windows error code fits in an i32; none ever reaches
            // the fallback.
            _ => io::Error::from_raw_os_error(i32::try_from(self.code).unwrap_or(i32::MAX)),
        }
    }
}

/// Whether `error` is a sharing violation or a lock violation: another
/// program holds the object open in a way that forbids the access asked
/// for.
pub(crate) fn in_use(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(code) if u32::try_from(code).is_ok_and(|code| code == ERROR_SHARING_VIOLATION || code == ERROR_LOCK_VIOLATION))
}

/// The answer of `check_deletable`, from the result of the open that asks
/// for exactly the deletion's access and sharing (`opened`).
///
/// A denial of access is a refusal of the deletion (`PermissionDenied`, as
/// it came). A sharing or lock violation is one too: the deletion's own open
/// would meet it, for as long as the other program holds its handle, and a
/// console holds its current folder so for as long as it runs (findings
/// RA7 and RS2 of the review of the Windows engines); it is reported as
/// `ResourceBusy`, the kind the walk gives its own reason. Anything else
/// (the entry has gone, it is being deleted, a name the system rejects) is
/// no refusal that can be predicted.
pub(crate) fn deletion_check(opened: io::Result<()>) -> io::Result<()> {
    match opened {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Err(error),
        Err(error) if in_use(&error) => Err(busy(error)),
        _ => Ok(()),
    }
}

/// The error of an open refused because another program holds the object
/// (see [`in_use`]), as the walk understands it: `ResourceBusy`, which it
/// reports with its own reason, wrapping the system's error.
fn busy(error: io::Error) -> io::Error {
    io::Error::new(io::ErrorKind::ResourceBusy, error)
}

/// The result of an open of a folder that the walk will hold (`opened`): a
/// sharing or lock violation is `ResourceBusy`, anything else is as it came.
///
/// Every folder the walk holds is opened sharing reading and writing but
/// not deletion, which pins it where it is (see [`SHARE_KEEP`]). Such an
/// open fails with a sharing violation where another program already holds
/// the folder with the right to delete it (or shares no reading or writing
/// with the walk's listing): a refusal that another program's handle
/// causes, as `check_deletable` predicts it for an entry, which the walk
/// reports with the same reason.
pub(crate) fn pinned<T>(opened: io::Result<T>) -> io::Result<T> {
    opened.map_err(|error| if in_use(&error) { busy(error) } else { error })
}

/// The open options of an open with the access `access`: `options`, with
/// [`FILE_COMPLETE_IF_OPLOCKED`] wherever the access asks for `DELETE` (the
/// check's open and the deletion's own). An open for attributes alone, or
/// for listing, breaks no oplock that it could wait for, and is left as it
/// is.
pub(crate) const fn open_options(access: u32, options: u32) -> u32 {
    if access & DELETE == 0 {
        options
    } else {
        options | FILE_COMPLETE_IF_OPLOCKED
    }
}

/// Opens through `open`, which asks the system once, retrying an open that
/// asks for `DELETE` (`access`) as long as another program holds the
/// object: after a sharing or a lock violation, up to [`HELD_OPEN_RETRIES`]
/// further attempts, each after `pause` has waited [`HELD_OPEN_PAUSE`]
/// (about 100 milliseconds in all), after which the refusal stands. Any
/// other outcome, and every outcome of an open that does not ask for
/// `DELETE`, is returned at once.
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
    access: u32,
    mut open: impl FnMut() -> Result<T, Failure>,
    mut pause: impl FnMut(Duration),
) -> Result<T, Failure> {
    let retries = if access & DELETE == 0 {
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

/// Whether a `FILE_STANDARD_INFO` says that a deletion is pending (the
/// `DeletePending` byte at offset 20).
pub(crate) fn delete_pending(raw: &[u8]) -> io::Result<bool> {
    let [pending] = bytes_at::<1>(raw, 20).ok_or_else(|| malformed(INFORMATION))?;
    Ok(pending != 0)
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
/// Returns the entries, and whether the class that answered identifies them
/// (gives each a file identifier).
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
        let identified = shape.id_offset.is_some();
        let first = match query(restart) {
            Ok(raw) => raw,
            Err(failure) if failure.unsupported() => continue,
            // An empty directory without "." and ".." (the root of a FAT
            // volume): nothing at all to list.
            Err(failure)
                if failure.code == ERROR_NO_MORE_FILES || failure.code == ERROR_FILE_NOT_FOUND =>
            {
                return Ok((Vec::new(), identified));
            }
            Err(failure) => return Err(failure.into_error()),
        };
        let mut entries = directory_entries(&first, shape)?;
        loop {
            match query(following) {
                Ok(more) => entries.extend(directory_entries(&more, shape)?),
                Err(failure) if failure.code == ERROR_NO_MORE_FILES => {
                    return Ok((entries, identified));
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

/// Asks for the deletion of an object through `set`, which sets an
/// information class of the deleting handle to a 32-bit value.
///
/// `FileDispositionInformationEx` with `FILE_DISPOSITION_DELETE |
/// FILE_DISPOSITION_POSIX_SEMANTICS` first: the name leaves its folder when
/// the deleting handle closes, whatever other handles remain (an antivirus
/// scanner's, the indexer's, the walk's own on a directory). Only where the
/// file system does not know the class or the flag (FAT, exFAT, older
/// releases: see [`UNSUPPORTED`]) is the classic `FileDispositionInformation`
/// asked for (`DeleteFile` = 1, a `BOOLEAN` in the first byte); never after
/// a refusal, which the classic disposition would meet as well. A directory
/// that is not empty is refused (`ERROR_DIR_NOT_EMPTY`, which the standard
/// library reports as `DirectoryNotEmpty`, on which the walk lists it
/// again), and so is a read-only object (`STATUS_CANNOT_DELETE`, reported as
/// access denied).
pub(crate) fn dispose(mut set: impl FnMut(i32, u32) -> Result<(), Failure>) -> io::Result<()> {
    match set(
        FILE_DISPOSITION_INFORMATION_EX,
        FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS,
    ) {
        Ok(()) => Ok(()),
        Err(failure) if failure.unsupported() => {
            set(FILE_DISPOSITION_INFORMATION, 1).map_err(Failure::into_error)
        }
        Err(failure) => Err(failure.into_error()),
    }
}

/// Proves, from a `FILE_STANDARD_INFO` read through the deleting handle
/// after its disposition was set (`answer`), that the system marked the
/// object for deletion: success is never assumed. A server that accepts a
/// disposition and then ignores it (finding RA3 of the review of the
/// Windows engines: a folder kept over SMB and reported removed) is caught
/// here.
pub(crate) fn proven_pending(answer: Result<Vec<u8>, Failure>) -> io::Result<()> {
    if delete_pending(&answer.map_err(Failure::into_error)?)? {
        Ok(())
    } else {
        Err(io::Error::other(
            "the system accepted its deletion, but did not mark it for deletion",
        ))
    }
}

/// Judges the look taken at a directory's name once the handle that
/// deleted it has closed: `look` is the identity of what holds the name now,
/// or why nothing could be read, and `deleted` that of the directory
/// deleted.
///
/// Nothing under the name (`NotFound`, which an entry still pending
/// deletion reports too, see [`Failure::into_error`]) is success, and so is
/// another object under it (the directory deleted went; something else took
/// its name). The very directory still there was kept, although it was
/// marked: it is reported as not empty, as a file system that keeps a folder
/// at the close does for a folder that is not. Any other failure (access
/// denied included) proves nothing, and is reported as it is.
pub(crate) fn after_removal(look: io::Result<Identity>, deleted: Identity) -> io::Result<()> {
    match look {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(now) if !now.differs(deleted) => Err(io::Error::new(
            io::ErrorKind::DirectoryNotEmpty,
            "it was not empty when it was to be deleted",
        )),
        Ok(_) => Ok(()),
    }
}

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

    /// Every status that keeps its own meaning becomes its own kind; every
    /// other failure keeps its Windows error code; unsupported classes are
    /// recognised, and nothing else is.
    #[test]
    fn failures_become_the_errors_the_walk_understands() {
        for status in [STATUS_DELETE_PENDING, STATUS_FILE_DELETED] {
            let error = Failure::native(status.cast_signed(), 5).into_error();
            assert_eq!(error.kind(), io::ErrorKind::NotFound, "{status:#x}");
            assert_eq!(error.raw_os_error(), None);
        }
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

    /// The check refuses on a denial and on a violation, each with its own
    /// kind, and passes everything else.
    #[test]
    fn deletion_checks_refuse_denials_and_violations() {
        assert!(deletion_check(Ok(())).is_ok());
        let denied = deletion_check(Err(io::Error::from(io::ErrorKind::PermissionDenied)))
            .expect_err("denied");
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        for code in [32, 33] {
            let busy = deletion_check(Err(io::Error::from_raw_os_error(code))).expect_err("busy");
            assert_eq!(busy.kind(), io::ErrorKind::ResourceBusy, "{code}");
        }
        for unanswered in [
            io::Error::from(io::ErrorKind::NotFound),
            io::Error::from(io::ErrorKind::InvalidInput),
        ] {
            assert!(deletion_check(Err(unanswered)).is_ok());
        }
    }

    /// An open that asks for `DELETE` meets a sharing or lock violation and
    /// is tried again, up to five more times, each after a pause of 20
    /// milliseconds; it succeeds as soon as the holder steps aside, and the
    /// refusal stands once the attempts are spent. Any other failure, and
    /// every open that does not ask for `DELETE`, is returned at once. The
    /// pauses are recorded, never slept.
    #[test]
    fn opens_for_deletion_wait_briefly_for_their_holders() {
        assert_eq!(HELD_OPEN_RETRIES, 5);
        assert_eq!(HELD_OPEN_PAUSE, Duration::from_millis(20));
        // A holder that steps aside after the third attempt.
        for (access, code) in [
            (DELETING_ACCESS, ERROR_SHARING_VIOLATION),
            (DELETE, ERROR_LOCK_VIOLATION),
        ] {
            let (mut attempts, mut pauses) = (0, Vec::new());
            let opened = retrying(
                access,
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
            DELETING_ACCESS,
            || -> Result<(), Failure> {
                attempts += 1;
                Err(failure(ERROR_SHARING_VIOLATION))
            },
            |pause| pauses.push(pause),
        );
        assert_eq!(refused, Err(failure(ERROR_SHARING_VIOLATION)));
        assert_eq!(attempts, HELD_OPEN_RETRIES + 1);
        assert_eq!(pauses.iter().sum::<Duration>(), Duration::from_millis(100));
        // Another failure, and any failure of an open that does not ask for
        // DELETE: at once, no pause.
        for (access, code) in [
            (DELETING_ACCESS, 5),
            (LISTING_ACCESS, ERROR_SHARING_VIOLATION),
            (EXAMINING_ACCESS, ERROR_LOCK_VIOLATION),
        ] {
            // One attempt, so no pause (a pause comes only before a retry).
            let mut attempts = 0;
            let outcome = retrying(
                access,
                || -> Result<(), Failure> {
                    attempts += 1;
                    Err(failure(code))
                },
                drop,
            );
            assert_eq!(outcome, Err(failure(code)));
            assert_eq!(attempts, 1, "{access:#x} {code}");
        }
        assert!(failure(32).held_open() && failure(33).held_open());
        assert!(!failure(5).held_open() && !failure(145).held_open());
    }

    /// Every open that asks for `DELETE` completes at once if it breaks an
    /// oplock; every other open is left as it is.
    #[test]
    fn opens_for_deletion_never_wait_on_oplocks() {
        for (access, options) in [
            (DELETING_ACCESS, FILE_NON_DIRECTORY_FILE),
            (DELETING_ACCESS, FILE_DIRECTORY_FILE),
            (DELETING_ACCESS, 0),
        ] {
            assert_eq!(
                open_options(access, options),
                options | FILE_COMPLETE_IF_OPLOCKED
            );
        }
        for (access, options) in [
            (
                LISTING_ACCESS,
                FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            ),
            (EXAMINING_ACCESS, 0),
        ] {
            assert_eq!(open_options(access, options), options);
        }
    }

    /// An open of a folder to be held (pinned) that meets another program's
    /// handle is `ResourceBusy`, wrapping the system's error; anything else
    /// is as it came.
    #[test]
    fn pinned_opens_tell_held_folders_apart() {
        assert_eq!(pinned(Ok(7)).ok(), Some(7));
        for code in [32, 33] {
            let busy = pinned::<()>(Err(io::Error::from_raw_os_error(code))).expect_err("held");
            assert_eq!(busy.kind(), io::ErrorKind::ResourceBusy, "{code}");
            assert!(
                busy.to_string().contains(&format!("os error {code}")),
                "{busy}"
            );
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

        let mut standard = vec![0_u8; STANDARD_INFO_SIZE];
        assert!(!delete_pending(&standard).expect("read"));
        standard[20] = 1;
        assert!(delete_pending(&standard).expect("read"));
        assert!(delete_pending(&standard[..20]).is_err());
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
    /// open the entry with that identifier.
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
    /// refusal.
    #[test]
    fn dispositions_fall_back_only_where_unsupported() {
        let mut asked = Vec::new();
        dispose(|class, value| {
            asked.push((class, value));
            Ok(())
        })
        .expect("disposed");
        assert_eq!(asked, [(64, 3)]);

        let mut asked = Vec::new();
        dispose(|class, value| {
            asked.push((class, value));
            if class == FILE_DISPOSITION_INFORMATION_EX {
                Err(failure(ERROR_INVALID_PARAMETER))
            } else {
                Ok(())
            }
        })
        .expect("disposed classically");
        assert_eq!(asked, [(64, 3), (13, 1)]);

        for refusal in [5, 32, 145] {
            let mut asked = 0;
            let error = dispose(|_, _| {
                asked += 1;
                Err(failure(refusal))
            })
            .expect_err("refused");
            assert_eq!(error.raw_os_error(), Some(refusal.cast_signed()));
            assert_eq!(asked, 1, "{refusal}: no fallback after a refusal");
        }
        let classic = dispose(|class, _| {
            if class == FILE_DISPOSITION_INFORMATION_EX {
                Err(failure(ERROR_NOT_SUPPORTED))
            } else {
                Err(failure(5))
            }
        })
        .expect_err("refused classically");
        assert_eq!(classic.raw_os_error(), Some(5));
    }

    /// A deletion is proven only by the mark the system set.
    #[test]
    fn deletions_must_be_proven() {
        let mut standard = vec![0_u8; STANDARD_INFO_SIZE];
        assert!(proven_pending(Ok(standard.clone())).is_err());
        standard[20] = 1;
        assert!(proven_pending(Ok(standard)).is_ok());
        assert_eq!(
            proven_pending(Err(failure(5)))
                .expect_err("unread")
                .raw_os_error(),
            Some(5)
        );
    }

    /// After a directory's deletion, what holds its name decides: nothing
    /// (or an entry still pending deletion) is success; another object
    /// means the one deleted went; the same directory was kept; any other
    /// failure, access denied included, proves nothing.
    #[test]
    fn removals_are_judged_by_what_holds_the_name() {
        let deleted = Identity {
            device: Some(7),
            inode: Some(42),
        };
        assert!(after_removal(Err(io::Error::from(io::ErrorKind::NotFound)), deleted).is_ok());
        let pending = Failure::native(STATUS_DELETE_PENDING.cast_signed(), 5).into_error();
        assert!(after_removal(Err(pending), deleted).is_ok());
        let denied = after_removal(
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            deleted,
        )
        .expect_err("not proven");
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        let kept = after_removal(Ok(deleted), deleted).expect_err("kept");
        assert_eq!(kept.kind(), io::ErrorKind::DirectoryNotEmpty);
        let other = Identity {
            inode: Some(43),
            ..deleted
        };
        assert!(after_removal(Ok(other), deleted).is_ok());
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

    /// An object opened for deletion must be plain, of the kind wanted, and
    /// of the identity expected where that is known.
    #[test]
    fn deletions_verify_what_they_opened() {
        let file = Examined {
            kind: FileKind::RegularFile,
            attributes: 0,
            device: 1,
            inode: 2,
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
}
