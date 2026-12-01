/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * remove_empty_dir and check_removable: removal of a directory tree that
 * holds nothing but junk, and the check that predicts it.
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

//! Removal of directory trees that hold nothing but junk.
//!
//! See [`remove_empty_dir`] for the contract, and the documentation of the
//! private module `walk` for the algorithm.

use std::fmt;
use std::path::Path;

use crate::error::Result;

mod backend;
#[cfg(unix)]
mod fd;
// The path-based backend serves the platforms that have no handle-based
// backend; on Unix and Windows it is compiled for the tests alone, which run
// every scenario against it as well.
#[cfg(any(not(any(unix, windows)), test))]
mod portable;
#[cfg(test)]
mod tests;
mod walk;
#[cfg(windows)]
mod windows;
// What the Windows system returns, read and judged in pure functions: used
// by the Windows backend, and compiled for the tests on every platform, so
// that every decision of that backend is tested everywhere.
#[cfg(any(windows, test))]
mod windows_info;

/// The backend used on this platform: directory handles and the `*at`
/// system calls.
#[cfg(unix)]
type DefaultBackend = fd::FdBackend;
/// The backend used on this platform: directory handles and opens relative
/// to them.
#[cfg(windows)]
type DefaultBackend = windows::WindowsBackend;
/// The backend used on this platform: paths.
#[cfg(not(any(unix, windows)))]
type DefaultBackend = portable::PortableBackend;

/// What a removal removed (or, from [`check_removable`], would remove).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct RemoveOutcome {
    /// The directories removed, the directory given included.
    pub directories_removed: usize,
    /// The junk files removed.
    pub files_removed: usize,
}

impl RemoveOutcome {
    /// The number of entries removed, directories and files together.
    #[must_use]
    pub const fn total(self) -> usize {
        self.directories_removed + self.files_removed
    }
}

impl fmt::Display for RemoveOutcome {
    /// Describes the counts in words, such as `1 directory, 3 files`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let directories = if self.directories_removed == 1 {
            "directory"
        } else {
            "directories"
        };
        let files = if self.files_removed == 1 {
            "file"
        } else {
            "files"
        };
        write!(
            formatter,
            "{} {directories}, {} {files}",
            self.directories_removed, self.files_removed
        )
    }
}

/// Removes the directory at `path` if it holds nothing but junk files.
///
/// - If `recursive` is `false`, the directory may hold only junk files; a
///   subdirectory, even an empty one, makes it not removable.
/// - If `recursive` is `true`, every directory of the tree may hold only
///   junk files and directories that satisfy the same rule.
///
/// A junk file is a regular file whose name is junk by the rules of
/// [`data`](crate::data) (see [`is_junk_file`](crate::is_junk_file)).
/// Anything else — a file that is not junk, a symbolic link, a special
/// file, a mount point of another file system — makes the tree not
/// removable. `path` itself must be a directory and not a symbolic link.
///
/// # Guarantees
///
/// The whole tree is checked before anything is removed, and then every
/// entry is checked again at the moment it is removed. **Nothing that is
/// not junk is ever removed**, even if the tree changes meanwhile, and on
/// Unix and Windows, where every entry is opened relative to its open
/// directory and no link or junction is ever followed, the removal can never
/// be redirected outside the tree (on a Windows network share, where the
/// server resolves each name afresh, every entry opened must be the one its
/// folder's listing identified, and a share that identifies none is
/// refused). On Windows the path given is read as Windows reads it (a
/// trailing dot or space of a name is stripped) unless it is verbatim
/// (`\\?\`), and a folder that carries named data streams is refused. If
/// the tree
/// does not change, the operation is all or nothing: either the whole tree
/// is removed, or nothing is and the error names the first offending entry
/// (entries are taken in bytewise order, depth first). If the tree changes
/// or the system refuses an operation that could not be predicted after
/// removal has begun, the error is [`JetsamError::Incomplete`], which
/// counts what was removed.
///
/// [`JetsamError::Incomplete`]: crate::JetsamError::Incomplete
///
/// # Errors
///
/// - [`NotFound`](crate::JetsamError::NotFound): nothing exists at `path`;
/// - [`NotADirectory`](crate::JetsamError::NotADirectory): `path` is not a
///   directory (a symbolic link to a directory is not one);
/// - [`ContainsNonJunk`](crate::JetsamError::ContainsNonJunk): the tree
///   holds an entry that is not junk; nothing was removed;
/// - [`Io`](crate::JetsamError::Io): the system refused an operation, or
///   the check predicted that it would (for lack of permission, a flag, a
///   sticky directory, or because `path` is a mount point); nothing was
///   removed;
/// - [`Incomplete`](crate::JetsamError::Incomplete): removal began and
///   stopped; its source says why.
///
/// ```
/// let dir = tempfile::tempdir()?;
/// let tree = dir.path().join("leftovers");
/// std::fs::create_dir(&tree)?;
/// std::fs::write(tree.join(".DS_Store"), b"")?;
/// std::fs::write(tree.join("draft.temp"), b"")?;
///
/// let outcome = jetsam::remove_empty_dir(&tree, false)?;
/// assert_eq!(outcome.to_string(), "1 directory, 2 files");
/// assert!(!tree.exists());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn remove_empty_dir(path: impl AsRef<Path>, recursive: bool) -> Result<RemoveOutcome> {
    walk::run(&DefaultBackend::default(), path.as_ref(), recursive, true)
}

/// Checks whether [`remove_empty_dir`] would remove the directory at
/// `path`, without changing anything, and returns what it would remove.
///
/// # Errors
///
/// As [`remove_empty_dir`], except that the error is never
/// [`Incomplete`](crate::JetsamError::Incomplete).
pub fn check_removable(path: impl AsRef<Path>, recursive: bool) -> Result<RemoveOutcome> {
    walk::run(&DefaultBackend::default(), path.as_ref(), recursive, false)
}
