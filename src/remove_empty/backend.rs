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
use std::path::Path;

use crate::is_junk::FileKind;

/// What the algorithm needs to know about a file system object, read
/// without following symbolic links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Meta {
    /// The kind of object.
    pub(crate) kind: FileKind,
    /// The device (file system) that holds it, where the platform says.
    pub(crate) device: Option<u64>,
    /// Its identity on that device (the inode on Unix, the file index on
    /// Windows), where the platform
    /// says: a directory replaced between its status and its opening shows
    /// up as another inode.
    pub(crate) inode: Option<u64>,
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

/// The operations the removal algorithm performs.
///
/// Every operation that takes a name works within an open directory and
/// never follows a symbolic link in that name.
pub(crate) trait Backend {
    /// An open directory.
    type Dir;

    /// Opens a directory by path, following symbolic links (used only for
    /// the parent of the directory to be removed).
    fn open_dir(&self, path: &Path) -> io::Result<Self::Dir>;

    /// Opens the directory `name` within `dir`, failing if it is not a
    /// directory, symbolic links included.
    fn open_dir_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<Self::Dir>;

    /// Reads the metadata of `name` within `dir`.
    fn stat_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<Meta>;

    /// Reads the metadata of an open directory.
    fn stat_dir(&self, dir: &Self::Dir) -> io::Result<Meta>;

    /// Lists the names in `dir`, without `.` and `..`, in any order.
    fn list(&self, dir: &Self::Dir) -> io::Result<Vec<OsString>>;

    /// Removes the non-directory `name` within `dir`.
    fn unlink_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<()>;

    /// Removes the empty directory `name` within `dir`.
    fn rmdir_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<()>;

    /// Fails if entries cannot be added to or removed from `dir` by this
    /// process, where the platform can say beforehand.
    fn check_writable(&self, dir: &Self::Dir) -> io::Result<()>;

    /// Fails with [`io::ErrorKind::PermissionDenied`] if the system would
    /// refuse to delete the entry `name` of `dir`, where the platform can
    /// say beforehand beyond what [`check_writable`](Self::check_writable)
    /// and the flags tell (the access control lists of macOS, which can deny
    /// the deletion of one entry, or of every entry of a directory). Never
    /// follows a symbolic link in `name`.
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
}
