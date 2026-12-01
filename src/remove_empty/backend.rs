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

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};

use crate::is_junk::FileKind;

/// The message of the error that stops a removal when a directory (or an
/// entry about to be deleted) is no longer the object the removal examined:
/// it was moved out of its place, or something else was put under its name.
/// The Python package reports the same words.
pub(crate) const MOVED: &str = "it was moved or replaced while it was being removed";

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

    /// Whether `self` and `other` are known to be different objects: their
    /// devices, or their identities on the device, are both known and
    /// differ.
    pub(crate) fn differs(self, other: Self) -> bool {
        differ(self.device, other.device) || differ(self.inode, other.inode)
    }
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
    /// for exactly that (SMB servers enforce the sharing too). The walk then
    /// looks at no chain of folders (see `walk.rs`). The descriptor backend
    /// of Unix cannot pin (no open descriptor stops a `rename`), nor can the
    /// path-based backend; for them the walk looks at the chain before every
    /// deletion, relisting and removal.
    fn pins_folders(&self) -> bool;

    /// Opens a directory by path, following symbolic links (used only for
    /// the parent of the directory to be removed). A backend that pins its
    /// folders fails with [`io::ErrorKind::ResourceBusy`] where another
    /// program holds the directory in a way that the pinning cannot share
    /// (with the right to delete it).
    fn open_dir(&self, path: &Path) -> io::Result<Self::Dir>;

    /// Opens the directory `name` within `dir`, failing if it is not a
    /// directory, symbolic links included, and, on a backend that pins its
    /// folders, with [`io::ErrorKind::ResourceBusy`] as
    /// [`open_dir`](Self::open_dir) does.
    fn open_dir_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<Self::Dir>;

    /// Reads the metadata of `name` within `dir`.
    fn stat_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<Meta>;

    /// Reads the metadata of an open directory.
    fn stat_dir(&self, dir: &Self::Dir) -> io::Result<Meta>;

    /// Reads the metadata of what `path` names, following symbolic links
    /// (used only where [`dir_path`](Self::dir_path) gives nothing, to
    /// compare the parent of the target, opened by path, with what its
    /// canonical path names afterwards).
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
    /// access control lists of macOS and Windows, which can deny the
    /// deletion of one entry, or of every entry of a directory), and with
    /// [`io::ErrorKind::ResourceBusy`] when another program holds the entry
    /// open without sharing its deletion (Windows). Any other failure is an
    /// answer the system could not give, not a refusal. Never follows a
    /// symbolic link in `name`.
    fn check_deletable(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<()>;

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
        return Some("it is marked read-only, immutable or append-only");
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
