/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The file-system operations that the removal algorithm needs, as a trait,
 * with the metadata it reads and the rules that predict a refused removal.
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

//! The file-system operations of the removal algorithm.
//!
//! The algorithm in [`super::walk`] is written once against [`Backend`].
//! Three backends implement it: two work through open directory handles,
//! one for Unix (`fd`, the `*at` system calls) and one for Windows
//! (`windows`, names opened relative to a handle, never following a
//! reparse point); the third works through paths (`portable`, for the tests
//! and any other platform). The tests add a fourth that injects failures
//! and races.

use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::is_junk::FileKind;

/// The message of the error that stops a removal when a directory (or an
/// entry about to be deleted) is no longer the object the removal examined:
/// it was moved out of its place, or something else was put under its name.
/// The Python package reports the same words.
pub(crate) const MOVED: &str = "it was moved or replaced while it was being removed";

/// The message with which a cleaning reports a folder that is no longer the
/// one it examined (moved out of its place, or something else put under its
/// name): a cleaning never removes a folder, so the words of [`MOVED`],
/// which say that it was being removed, would be wrong (a minor finding of
/// the hostile review of 0.4.0). The Python package reports the same words.
pub(crate) const MOVED_CLEANING: &str = "it was moved or replaced while it was being cleaned";

/// The message of the error that stops the deletion of a file whose
/// judgement rested on its age (data schema 5: `.tmp`) or on its content (a
/// `._NAME` read off macOS) when the file has changed since it was
/// examined: one of its times is another, so it is young again, and stays.
/// The Python package reports the same words. The Windows backend, which
/// deletes through a handle, sees it there; every other backend in the look
/// that the walk takes at the file immediately before its unlink (finding
/// U1 of the hostile review of 0.4.0; see `walk.rs`).
pub(crate) const CHANGED: &str = "it was changed while it was being removed, and is young again";

/// The words of a file judged by its age or its contents of which no time
/// is known, by the walk or through the handle that would delete it: it
/// cannot be shown unchanged since it was judged, and stays (review finding
/// F7 of 0.4.0: it fails closed). The Python package reports the same
/// words. Only the Windows backend, which deletes through a handle, can see
/// it.
#[cfg(any(windows, test))]
pub(crate) const UNTIMED: &str =
    "its times are not known, so it cannot be shown unchanged since it was judged, and it stays";

/// The words of a file judged by its age or its contents of which no
/// identity (device and inode) is known, at its judgement or at the look
/// that the walk takes at it immediately before its unlink: it cannot be
/// shown to be the file that was judged, and stays (it fails closed, as
/// `UNTIMED` does for its times). A file judged by its name alone is
/// deleted without one, as before. The Python package reports the same
/// words. Only a backend that neither pins its folders nor reads
/// identities can see it: the path-based backend, off Unix.
pub(crate) const UNIDENTIFIED: &str =
    "its identity is not known, so it cannot be shown to be the file that was judged, and it stays";

// --- The reasons of the refusals --------------------------------------------------
//
// Each is the whole reason that a refusal gives, in the same words as the
// Python package's (junk_cleaner._backend), so that the two libraries say
// the same thing about the same entry. The walk reports each with the kind
// of error that its `Refusal` carries (the Python package with the errno
// beside it in its own table).

/// The system denies the deletion: an access control list (macOS, Windows),
/// or a folder's `FILE_DELETE_CHILD` withheld. `PermissionDenied` (`EACCES`).
pub(crate) const DENIED: &str =
    "the system denies its deletion (an access control list, for example)";

/// A flag forbids the change: a read-only file or folder of Windows, or the
/// immutable or append-only flags of macOS. `PermissionDenied` (`EACCES`).
pub(crate) const READ_ONLY: &str = "it is marked read-only, immutable or append-only";

/// Another program holds the entry open in a way that the removal's own
/// open cannot share: with the right to delete it, or without sharing its
/// deletion (the deletion's open, which shares reading and writing but not
/// deletion, and asks for `DELETE`), or without sharing its reading (the
/// open that holds a folder to list it). A console holds its current folder
/// without sharing its deletion. `ResourceBusy` (`EBUSY`).
#[cfg(any(windows, test))]
pub(crate) const IN_USE: &str = "another program holds it open in a way that the removal cannot share (a console's current folder, for example)";

/// Another program holds the entry with an opportunistic lock (or the lease
/// of a network client) that the deletion had to break, and did not let go
/// of it within the bound the removal waits for (about a tenth of a second
/// on a local volume, five seconds on a network share): the wait was
/// cancelled, and the system confirmed that the entry was not marked for
/// deletion. Met only in the removal, since the check makes no deletion
/// that could meet it. `ResourceBusy` (`EBUSY`).
#[cfg(any(windows, test))]
pub(crate) const WAITED: &str =
    "another program holds it open and did not let go of it when asked (an opportunistic lock)";

/// The system did not answer the removal's request to delete the entry,
/// although the request was cancelled again and again (for a second after
/// a tenth of a second on a local volume, or for ten seconds after five
/// seconds on a network share), so it was left to the thread that made it:
/// the request
/// may yet take effect when the system answers it, and the entry may yet be
/// deleted, whether or not this process still runs then. Met only in the
/// removal, which stops there: the check asks the system to delete nothing
/// (finding R6 of the focused review of 1st December 2026: these words
/// were given to a dry run too, while the check marked entries for
/// deletion). `TimedOut` (`ETIMEDOUT`).
#[cfg(any(windows, test))]
pub(crate) const UNANSWERED: &str = "the system did not answer the request to delete it, and its wait could not be cancelled: it may yet be deleted";

/// The system did not answer the reading of a file's content (a `._NAME`
/// read off macOS: see the owner's decision 14 of 2nd December 2026),
/// although it was cancelled again and again within the limits of a
/// deletion's wait (the owner's decision of 1st December 2026 that no wait
/// on another program is unbounded), so it was left to the thread that made
/// it. A reading changes nothing, so nothing may yet happen: the file is
/// kept, as any file that cannot be read with certainty is. `TimedOut`.
#[cfg(any(windows, test))]
pub(crate) const UNREAD: &str =
    "the system did not answer the reading of it, and its wait could not be cancelled";

/// On a volume where a deletion takes effect only once every handle to the
/// entry has closed (FAT, exFAT, a network share), another program holds
/// the entry open: deleted, it would stay in its folder, marked, until that
/// program closed it, and its folder could not be removed meanwhile.
/// `ResourceBusy` (`EBUSY`).
#[cfg(any(windows, test))]
pub(crate) const LINGERING: &str = "another program holds it open, and on this volume it would stay, marked for deletion, until that program closed it";

/// Another program has marked the entry for deletion, and still holds it
/// open, so its name stays where it is, and its folder cannot be removed
/// until that program closes it. `ResourceBusy` (`EBUSY`) where the check
/// refuses it; everywhere else the entry has gone as far as the removal is
/// concerned (see [`being_deleted`]).
#[cfg(any(windows, test))]
pub(crate) const BEING_DELETED: &str = "another program is deleting it and still holds it open";

/// A running program has the file loaded as an image (an executable or a
/// library that it runs), which Windows never lets anyone delete. Met only
/// in the removal, by the disposition that the system refuses: no open
/// tells it, and the check asks the system to delete nothing, so it cannot
/// foresee it. `ExecutableFileBusy` (`ETXTBSY`).
#[cfg(any(windows, test))]
pub(crate) const LOADED: &str = "a running program has it loaded";

/// The medium is write-protected (a locked SD card, a read-only virtual
/// disk). `ReadOnlyFilesystem` (`EROFS`).
#[cfg(any(windows, test))]
pub(crate) const WRITE_PROTECTED: &str = "it lies on a write-protected medium";

/// The network share denies the deletion (a share that is read-only, or
/// whose permissions deny it). `PermissionDenied` (`EACCES`).
#[cfg(any(windows, test))]
pub(crate) const SHARE_DENIED: &str =
    "the network share denies its deletion (a read-only share, for example)";

/// A refusal of the system that a backend foresees, or meets, with the
/// words that the walk reports for it and the kind of error it reports it
/// with: the payload of the [`io::Error`] the backend returns (see
/// `refused`, which makes one, and [`refusal`], which finds one).
///
/// The kind of the error that carries a refusal is usually the refusal's
/// own; `being_deleted` alone carries one in an error of another kind
/// (`NotFound`), because an entry that someone else is deleting has gone
/// for every purpose but the check's. Only the Windows backend (and the
/// tests) make refusals; elsewhere the walk only ever looks for one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(any(windows, test)),
    allow(
        dead_code,
        reason = "only the Windows backend makes refusals; elsewhere the walk only looks for one"
    )
)]
pub(crate) struct Refusal {
    /// The kind of error with which the walk reports the refusal.
    pub(crate) kind: io::ErrorKind,
    /// The reason, one of the constants of this module.
    pub(crate) reason: &'static str,
}

impl fmt::Display for Refusal {
    /// The reason, as the walk reports it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.reason)
    }
}

impl Error for Refusal {}

/// The error of a refusal with the reason `reason`, of the kind `kind`.
#[cfg(any(windows, test))]
pub(crate) fn refused(kind: io::ErrorKind, reason: &'static str) -> io::Error {
    io::Error::new(kind, Refusal { kind, reason })
}

/// The refusal that `error` carries, if a backend made it one (see
/// [`Refusal`]); `None` for an error of the system as it came.
pub(crate) fn refusal(error: &io::Error) -> Option<Refusal> {
    error.get_ref()?.downcast_ref::<Refusal>().copied()
}

/// The error of an entry that another program has marked for deletion and
/// still holds open (`STATUS_DELETE_PENDING` on Windows): `NotFound`, so
/// that every operation of the walk takes the entry for one that has gone,
/// and never counts it as removed by this removal; but carrying the refusal
/// [`BEING_DELETED`], so that the check, which must foresee that its folder
/// cannot be removed, refuses it (finding TP2 of the final review of the
/// Windows engines).
#[cfg(any(windows, test))]
pub(crate) fn being_deleted() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        Refusal {
            kind: io::ErrorKind::ResourceBusy,
            reason: BEING_DELETED,
        },
    )
}

/// Whether two values are both known and equal.
pub(crate) fn same<T: PartialEq>(first: Option<T>, second: Option<T>) -> bool {
    matches!((first, second), (Some(first), Some(second)) if first == second)
}

/// Whether two values are both known and differ. A value that a platform
/// does not report (`None`) never differs from anything: the comparisons
/// built on it then pass rather than guess.
pub(crate) fn differ<T: PartialEq>(first: Option<T>, second: Option<T>) -> bool {
    matches!((first, second), (Some(first), Some(second)) if first != second)
}

/// The identity of a file system object: the device (file system) that
/// holds it and its identity on that device, where the platform says. Two
/// objects with the same known identity are the same object, whatever names
/// they are reached by.
///
/// On Windows the device is the 64-bit volume serial number and the inode
/// the 128-bit file identifier of `FileIdInfo`; `ReFS` needs all 128 bits (its
/// 64-bit file index need not be unique), and identities decide whether the
/// removal may go on, so they are never folded into fewer bits (two objects
/// would then compare equal). The 64-bit inodes of Unix fit without loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Identity {
    /// The device, where the platform says.
    pub(crate) device: Option<u64>,
    /// The identity on that device, where the platform says.
    pub(crate) inode: Option<u128>,
}

impl Identity {
    /// No identity at all: whatever it is compared with, nothing differs
    /// (as the path-based backend on Windows reports none). The tests pass
    /// it where they do not want a comparison.
    #[cfg(test)]
    pub(crate) const UNKNOWN: Self = Self {
        device: None,
        inode: None,
    };

    /// No identity to hold a file to: the Windows backend reads a file's
    /// content with it, checking only that what opened is a plain file,
    /// since the caller compares the identity that the read returns.
    #[cfg(windows)]
    pub(crate) const UNKNOWN_HERE: Self = Self {
        device: None,
        inode: None,
    };

    /// Whether `self` and `other` are known to be different objects: their
    /// devices, or their identities on the device, are both known and
    /// differ.
    pub(crate) fn differs(self, other: Self) -> bool {
        differ(self.device, other.device) || differ(self.inode, other.inode)
    }

    /// Whether the whole identity is known: the device and the identity on
    /// it, without which an object cannot be shown to be another one's
    /// equal.
    pub(crate) const fn known(self) -> bool {
        self.device.is_some() && self.inode.is_some()
    }
}

/// Bytes read from a regular file through a handle or descriptor opened
/// relative to its folder (see [`Backend::read_at`]), with what that very
/// handle says of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Excerpt {
    /// The bytes read, as many as were asked for unless the file ends
    /// first.
    pub(crate) bytes: Vec<u8>,
    /// The size of the file, in bytes.
    pub(crate) size: u64,
    /// The identity of the file read, so that the caller can hold it to the
    /// file it examined.
    pub(crate) identity: Identity,
    /// The newest of its modification, change and creation times, as the
    /// handle read them, so that the caller can tell a file changed since
    /// it was examined.
    pub(crate) newest: Option<SystemTime>,
}

/// What the algorithm needs to know about a file system object, read
/// without following symbolic links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Meta {
    /// The kind of object.
    pub(crate) kind: FileKind,
    /// The device (file system) that holds it, where the platform says.
    pub(crate) device: Option<u64>,
    /// Its identity on that device (the inode on Unix, the 128-bit file
    /// identifier on Windows), where the platform says: a directory replaced
    /// between its status and its opening shows up as another inode (see
    /// [`Identity`] for why it is 128 bits wide).
    pub(crate) inode: Option<u128>,
    /// The mount that holds it, where the platform says (the mount ID of
    /// Linux, read from an open directory): a bind mount of the same file
    /// system has the same device as its parent, but another mount.
    pub(crate) mount: Option<u64>,
    /// The user that owns it, where the platform has owners.
    pub(crate) owner: Option<u32>,
    /// Whether it is a directory with the sticky bit, in which only the
    /// owner of an entry or of the directory may remove the entry.
    pub(crate) sticky: bool,
    /// Whether it is marked so that it cannot be removed or changed: the
    /// immutable or append-only flags of macOS, or the read-only attribute
    /// of a Windows file.
    pub(crate) immutable: bool,
    /// The newest of its modification, change and creation times, where
    /// the platform gives them (see [`crate::age`]): what a deletion bound
    /// to the file compares again (any change keeps the file), and the time
    /// from which its age is reckoned where the list of reboot operations of
    /// Windows cannot be read (the owner's decision 15). Never its access
    /// time. `None` where none is known.
    pub(crate) newest: Option<SystemTime>,
    /// Its last modification time, where the platform gives it: the time
    /// from which its age is reckoned (the owner's decision 15 of 2nd
    /// December 2026; see [`crate::age`]). `None` where it is not known:
    /// the file is then young.
    pub(crate) modified: Option<SystemTime>,
}

impl Meta {
    /// Its identity: the device and the inode together.
    pub(crate) const fn identity(&self) -> Identity {
        Identity {
            device: self.device,
            inode: self.inode,
        }
    }
}

/// The operations the removal algorithm performs.
///
/// Every operation that takes a name works within an open directory and
/// never follows a symbolic link in that name.
pub(crate) trait Backend {
    /// An open directory.
    type Dir;

    /// Whether this backend pins its folders: whether every directory it
    /// opens ([`open_dir`](Self::open_dir), [`open_dir_at`](Self::open_dir_at))
    /// stays where it is, under its name, for as long as it is held open,
    /// because no other program can rename, move or delete it meanwhile.
    ///
    /// The Windows backend pins: it opens every folder without sharing its
    /// deletion, and renaming or deleting a folder needs an open that asks
    /// for exactly that. Windows enforces that sharing against every program
    /// of the computer, and a Windows server against every client of a
    /// share (verified through `\\localhost\C$`); a server that enforces
    /// the sharing of its own clients only (Samba, against the programs of
    /// the server itself or its NFS clients) pins nothing against those.
    /// The walk then looks at no chain of folders (see `walk.rs`). The
    /// descriptor backend of Unix cannot pin (no open descriptor stops a
    /// `rename`), nor can the path-based backend; for them the walk looks at
    /// the chain before every deletion, relisting and removal.
    fn pins_folders(&self) -> bool;

    /// Opens a directory by path, following symbolic links (used only for
    /// the parent of the directory to be removed). A backend that pins its
    /// folders fails with a [`Refusal`] of
    /// `IN_USE` where another program holds the directory in a way that
    /// the pinning cannot share (with the right to delete it, or without
    /// sharing its reading).
    fn open_dir(&self, path: &Path) -> io::Result<Self::Dir>;

    /// Opens the directory `name` within `dir`, failing if it is not a
    /// directory, symbolic links included, and, on a backend that pins its
    /// folders, with a [`Refusal`] as [`open_dir`](Self::open_dir) does.
    fn open_dir_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<Self::Dir>;

    /// Reads the metadata of `name` within `dir`.
    fn stat_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<Meta>;

    /// Reads the metadata of an open directory.
    fn stat_dir(&self, dir: &Self::Dir) -> io::Result<Meta>;

    /// Reads the metadata of what `path` names, following symbolic links:
    /// used only for the parent of the target, where
    /// [`dir_path`](Self::dir_path) gives nothing (to compare the parent,
    /// opened by path, with what its canonical path names afterwards), and,
    /// on a backend that does not pin its folders, to make sure that the
    /// parent still lies where the removal located it (see `walk.rs`).
    fn stat_path(&self, path: &Path) -> io::Result<Meta>;

    /// The path of the open directory `dir`, as the system reads it back
    /// from the handle itself (`GetFinalPathNameByHandleW` on Windows,
    /// `F_GETPATH` on macOS, `/proc/self/fd` on Linux), links resolved; or
    /// `None` where the platform gives no such path (the path-based
    /// backend, Linux without `/proc`). Used only for the parent of the
    /// target, to decide whether the target lies inside an unsafe folder
    /// on the very directory that was opened.
    fn dir_path(&self, dir: &Self::Dir) -> Option<PathBuf>;

    /// Lists the names in `dir`, without `.` and `..`, in any order.
    fn list(&self, dir: &Self::Dir) -> io::Result<Vec<OsString>>;

    /// Whether the open directory `dir` carries named data streams: data
    /// that belongs to the directory itself, is no entry of it, and goes
    /// with it when it is removed. Only Windows has them (the extended
    /// attributes of Unix are left out by design: see the README).
    fn named_streams(&self, dir: &Self::Dir) -> io::Result<bool>;

    /// Removes the non-directory `name` within `dir`, which the walk
    /// examined as `expected`. A backend that can bind the deletion to the
    /// object it examines (Windows) refuses, with [`MOVED`], an object of
    /// another known identity; what is not known compares with nothing.
    fn unlink_at(&self, dir: &Self::Dir, name: &OsStr, expected: Identity) -> io::Result<()>;

    /// Removes the non-directory `name` within `dir` as
    /// [`unlink_at`](Self::unlink_at) does, when the walk judged it junk by
    /// its age (data schema 5: `.tmp`), whose newest time it found to be
    /// `newest`: the file must not have changed since. A backend that
    /// deletes through a handle to the object (Windows) reads the file's
    /// times through that very handle and refuses, with `CHANGED`, a file
    /// whose newest time is another; for every other backend the walk took
    /// the file's status again immediately before (its identity and its
    /// times compared with those judged: see `walk.rs`), and the interval
    /// between that look and the unlink is the remaining window that the
    /// README states; this default unlinks.
    fn unlink_aged(
        &self,
        dir: &Self::Dir,
        name: &OsStr,
        expected: Identity,
        newest: Option<SystemTime>,
    ) -> io::Result<()> {
        let _ = newest;
        self.unlink_at(dir, name, expected)
    }

    /// Reads up to `len` bytes of the regular file `name` within `dir`
    /// from `offset`, through a handle or descriptor opened relative to
    /// `dir` that never follows a link and fails on anything but a regular
    /// file, and returns them with what that handle says of the file (see
    /// [`Excerpt`]). Used to read the content of a companion `._NAME` off
    /// macOS (the owner's decision 14 of 2nd December 2026: it is junk
    /// there only if it holds no resource fork with content). Changes
    /// nothing; the time it was last read may change, which no judgement
    /// looks at.
    fn read_at(
        &self,
        dir: &Self::Dir,
        name: &OsStr,
        offset: u64,
        len: usize,
    ) -> io::Result<Excerpt>;

    /// Removes the empty directory `name` within `dir`, which the walk
    /// opened as `expected` (compared as [`unlink_at`](Self::unlink_at)
    /// compares). The walk has given up its own handle on the directory
    /// first, which a backend that pins its folders needs (see
    /// [`pins_folders`](Self::pins_folders)).
    fn rmdir_at(&self, dir: &Self::Dir, name: &OsStr, expected: Identity) -> io::Result<()>;

    /// Fails if entries cannot be added to or removed from `dir` by this
    /// process, where the platform can say beforehand.
    fn check_writable(&self, dir: &Self::Dir) -> io::Result<()>;

    /// Fails if the system would refuse to delete the entry `name` of
    /// `dir`, where the platform can say beforehand beyond what
    /// [`check_writable`](Self::check_writable) and the flags tell: with
    /// [`io::ErrorKind::PermissionDenied`] when it denies the deletion (the
    /// access control lists of macOS, which can deny the deletion of one
    /// entry, or of every entry of a directory), or with an error that
    /// carries a [`Refusal`], which says why in the words the walk reports
    /// (Windows: a denial, another program's handle, an entry that another
    /// program is deleting, a write-protected medium, a read-only share, an
    /// entry that would linger). Any other failure is an answer the system
    /// could not give, not a refusal. Never follows a symbolic link in
    /// `name`.
    ///
    /// Changes nothing at all: a backend may open, read and close, and
    /// never asks the system to delete, mark or write anything (the owner's
    /// decision of 1st December 2026), so that a dry run changes nothing
    /// whatever happens to it. What only an attempt to delete could learn
    /// (Windows: a mapped image, an opportunistic lock not let go of) is
    /// not foreseen; the removal meets it.
    fn check_deletable(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<()>;

    /// As [`check_deletable`](Self::check_deletable), for an entry whose
    /// deletion will be bound to the file as the walk judged it
    /// ([`unlink_aged`](Self::unlink_aged): a file judged by its age, or a
    /// companion by its contents). A backend whose bound deletion refuses
    /// more than a plain one (Windows, which opens such a file sharing
    /// reading alone, so that one held open to be written is refused:
    /// review finding T1) foresees that too; every other backend, this
    /// default, foresees what `check_deletable` does.
    fn check_deletable_bound(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<()> {
        self.check_deletable(dir, name)
    }

    /// The effective user of this process, where the platform has users.
    fn effective_uid(&self) -> Option<u32>;
}

/// Predicts whether removing `entry` from the directory `dir` will be
/// refused, for a process running as `euid`, and if so why.
///
/// This catches the predictable refusals (flags and the sticky bit) before
/// anything is removed. It cannot catch every one: the Linux immutable
/// attribute, for example, is invisible to `stat`.
pub(crate) fn removal_blocker(dir: &Meta, entry: &Meta, euid: Option<u32>) -> Option<&'static str> {
    // A flagged entry cannot be unlinked, even by the superuser, until the
    // flag is cleared (a Windows read-only file likewise).
    if entry.immutable {
        return Some(READ_ONLY);
    }
    // A flagged directory forbids changes to its list of entries.
    if dir.immutable {
        return Some("its directory is marked immutable or append-only");
    }
    // In a sticky directory (S_ISVTX, as /tmp), only the superuser, the
    // directory's owner and the entry's owner may remove the entry. Where
    // the platform has no owners (None), the rule cannot apply.
    if dir.sticky
        && let (Some(euid), Some(dir_owner), Some(entry_owner)) = (euid, dir.owner, entry.owner)
        && euid != 0
        && euid != dir_owner
        && euid != entry_owner
    {
        return Some("its directory is sticky and it belongs to another user");
    }
    None
}

#[cfg(test)]
mod tests {
    //! Tests of the prediction of refused removals.

    use super::*;

    /// A plain directory and a plain entry owned by user `owner`.
    fn meta(kind: FileKind, owner: u32) -> Meta {
        Meta {
            kind,
            device: Some(1),
            inode: Some(2),
            mount: None,
            owner: Some(owner),
            sticky: false,
            immutable: false,
            newest: None,
            modified: None,
        }
    }

    /// Nothing blocks the removal of an ordinary entry.
    #[test]
    fn ordinary_entries_are_not_blocked() {
        let dir = meta(FileKind::Directory, 501);
        let entry = meta(FileKind::RegularFile, 501);
        assert_eq!(removal_blocker(&dir, &entry, Some(501)), None);
        assert_eq!(removal_blocker(&dir, &entry, None), None);
    }

    /// Flags on the entry or on its directory block the removal.
    #[test]
    fn flags_block_removal() {
        let dir = meta(FileKind::Directory, 501);
        let mut entry = meta(FileKind::RegularFile, 501);
        entry.immutable = true;
        assert!(
            removal_blocker(&dir, &entry, Some(0))
                .expect("blocked")
                .contains("read-only")
        );
        let mut locked = dir;
        locked.immutable = true;
        let entry = meta(FileKind::RegularFile, 501);
        assert!(
            removal_blocker(&locked, &entry, Some(501))
                .expect("blocked")
                .contains("directory")
        );
    }

    /// In a sticky directory, only the superuser, the directory's owner and
    /// the entry's owner may remove an entry.
    #[test]
    fn sticky_directories_protect_other_users() {
        let mut dir = meta(FileKind::Directory, 0);
        dir.sticky = true;
        let entry = meta(FileKind::RegularFile, 502);
        assert!(
            removal_blocker(&dir, &entry, Some(501))
                .expect("blocked")
                .contains("sticky")
        );
        assert_eq!(
            removal_blocker(&dir, &entry, Some(502)),
            None,
            "the entry's owner"
        );
        assert_eq!(
            removal_blocker(&dir, &entry, Some(0)),
            None,
            "the superuser"
        );
        let mut own_dir = dir;
        own_dir.owner = Some(501);
        assert_eq!(
            removal_blocker(&own_dir, &entry, Some(501)),
            None,
            "the directory's owner"
        );
        // Without owners (Windows), the sticky rule cannot apply.
        assert_eq!(removal_blocker(&dir, &entry, None), None);
    }

    /// A refusal travels in its error, which it describes, with its own
    /// kind; an error of the system carries none; an entry that another
    /// program is deleting has gone (`NotFound`), and carries the refusal
    /// that the check reports, of another kind.
    #[test]
    fn refusals_travel_in_their_errors() {
        let error = refused(io::ErrorKind::ResourceBusy, IN_USE);
        assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(error.to_string(), IN_USE);
        assert_eq!(
            refusal(&error),
            Some(Refusal {
                kind: io::ErrorKind::ResourceBusy,
                reason: IN_USE
            })
        );
        assert_eq!(refusal(&io::Error::from_raw_os_error(16)), None);
        assert_eq!(refusal(&io::Error::other("plain")), None);
        let pending = being_deleted();
        assert_eq!(pending.kind(), io::ErrorKind::NotFound);
        assert_eq!(pending.to_string(), BEING_DELETED);
        assert_eq!(
            refusal(&pending).map(|refusal| refusal.kind),
            Some(io::ErrorKind::ResourceBusy)
        );
        // Every reason is a sentence fragment of its own, and no two are
        // the same words.
        let reasons = [
            DENIED,
            READ_ONLY,
            IN_USE,
            WAITED,
            UNANSWERED,
            LINGERING,
            BEING_DELETED,
            LOADED,
            WRITE_PROTECTED,
            SHARE_DENIED,
            MOVED,
            MOVED_CLEANING,
            CHANGED,
        ];
        for (index, reason) in reasons.iter().enumerate() {
            assert!(!reason.is_empty() && !reason.ends_with('.'), "{reason}");
            assert!(!reasons[index + 1..].contains(reason), "{reason}");
        }
    }

    /// Values are the same, or differ, only when both are known.
    #[test]
    fn values_compare_only_when_known() {
        assert!(same(Some(1), Some(1)));
        assert!(!same(Some(1), Some(2)));
        assert!(!same::<u8>(None, None));
        assert!(!same(Some(1), None));
        assert!(differ(Some(1), Some(2)));
        assert!(!differ(Some(1), Some(1)));
        assert!(!differ(None, Some(1)));
        assert!(!differ(Some(1), None));
    }

    /// Identities differ when their devices or their inodes are known and
    /// differ, the full 128 bits of an inode included; an unknown identity
    /// differs from nothing.
    #[test]
    fn identities_differ_only_by_what_is_known() {
        let meta = meta(FileKind::Directory, 501);
        let identity = meta.identity();
        assert_eq!(
            identity,
            Identity {
                device: Some(1),
                inode: Some(2)
            }
        );
        assert!(!identity.differs(identity));
        assert!(!identity.differs(Identity::UNKNOWN));
        assert!(!Identity::UNKNOWN.differs(identity));
        let elsewhere = Identity {
            device: Some(9),
            ..identity
        };
        assert!(identity.differs(elsewhere));
        // Two identifiers that agree in their low 64 bits are still two
        // objects (ReFS).
        let high = Identity {
            inode: Some(2 | (1 << 64)),
            ..identity
        };
        assert!(identity.differs(high));
    }
}
