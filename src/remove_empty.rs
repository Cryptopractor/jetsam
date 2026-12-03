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
use std::io;
use std::path::Path;

use crate::error::Result;
use crate::is_junk::Judge;
use crate::options::Options;

pub(crate) mod backend;
mod clean;
#[cfg(unix)]
mod fd;
// The path-based backend serves the platforms that have no handle-based
// backend; on Unix and Windows it is compiled for the tests alone, which run
// every scenario against it as well.
#[cfg(any(not(any(unix, windows)), test))]
pub(crate) mod portable;
mod system_folders;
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

/// Removes the directory at `path` if it holds nothing but junk files,
/// under `options`.
///
/// - Without [`Options::recursive`], the directory may hold only junk
///   files, junk folders (`__pycache__`) and describer folders (`@eaDir`),
///   these removed whole, whatever they hold, folders named like unsafe ones
///   included (the owner's decision); any other subdirectory, even an empty
///   one, makes it not removable.
/// - With it, every directory of the tree may hold only junk files and
///   directories that satisfy the same rule.
/// - With [`Options::allow_unsafe`], a regular file whose name only
///   overridable unsafe rules match counts as junk (see
///   [`is_junk_name`](crate::is_junk_name)); a folder never changes, so an
///   unsafe folder (`.Trashes`) still refuses the removal, unless it lies
///   inside a junk or describer folder, which goes whole, option or not.
///
/// A junk file is a regular file whose name is junk by the rules of
/// [`data`](crate::data) (see [`is_junk_file`](crate::is_junk_file)).
/// Anything else — a file that is not junk, a symbolic link, a special
/// file, a mount point of another file system — makes the tree not
/// removable. `path` itself must be a directory and not a symbolic link,
/// with a trailing separator too: `link/` and `link/.`, and on Windows
/// `link\` and `link\.`, a junction included, are refused as the link
/// ([`JetsamError::NotADirectory`](crate::JetsamError::NotADirectory)), and
/// a removal never reaches the directory that the link leads to, which it
/// would remove while the link was left dangling ([`clean_dir`](crate::clean_dir),
/// which removes no folder, takes them as POSIX resolves them); a junk or
/// describer folder given as `path` is judged entry by entry, like any
/// other. Nor may `path` be, or lie inside, a folder of the operating system
/// or of installed software, compared by identity and by canonical path
/// (`C:\Windows`, `C:\Program Files`, `/usr`, `/Library`, `/etc`: the lists
/// are in the README), and a tree that holds one is not removed.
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
/// counts what was removed: the removal stops at the first failure that
/// its check could not foresee, since a tree that cannot be removed whole
/// need not be emptied further, and one that changes under a removal is
/// best left alone at once (the owner's decision 5 of 2nd December 2026;
/// `clean_dir` carries on instead).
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
/// - [`Io`](crate::JetsamError::Io): `path` is, or lies inside, a folder
///   of the operating system or of installed software, or the tree holds
///   one; the system refused an operation, or the check predicted that it
///   would (for lack of permission, a flag, a sticky directory, or because
///   `path` is a mount point); nothing was removed;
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
/// let outcome = jetsam::remove_empty_dir(&tree, &jetsam::Options::new())?;
/// assert_eq!(outcome.to_string(), "1 directory, 2 files");
/// assert!(!tree.exists());
///
/// // A backup is not junk, unless the unsafe option allows it; on Windows
/// // the option is suspended while the system's list of files to rename or
/// // delete at the next restart cannot be read, and the refusal says so.
/// std::fs::create_dir(&tree)?;
/// std::fs::write(tree.join("draft.bak"), b"")?;
/// assert!(jetsam::remove_empty_dir(&tree, &jetsam::Options::new()).is_err());
/// let allowing = jetsam::Options::new().allow_unsafe(true);
/// match jetsam::remove_empty_dir(&tree, &allowing) {
///     Ok(outcome) => assert_eq!(outcome.to_string(), "1 directory, 1 file"),
///     Err(jetsam::JetsamError::ContainsNonJunk {
///         reason: jetsam::NonJunkReason::UnsafeSuspended(rule),
///         ..
///     }) => assert!(cfg!(windows) && rule.key == "bak" && tree.exists()),
///     Err(error) => return Err(error.into()),
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn remove_empty_dir(path: impl AsRef<Path>, options: &Options) -> Result<RemoveOutcome> {
    remove(path.as_ref(), Judge::here(*options), true)
}

/// Reads up to `len` bytes of the regular file at `path` from `offset`,
/// through the backend of this platform: its folder opened by path, and the
/// file relative to it, never following a link (on Unix never waiting on a
/// pipe put in its place; on Windows through the engine, whose reading
/// another program's oplock holds only within the limits of a deletion's
/// wait), with what that reading's own descriptor or handle says of the
/// file (its size, identity and newest time), to which the caller binds the
/// reading. The reading of a companion by [`classify`](crate::classify),
/// which works through paths.
pub(crate) fn read_beside(path: &Path, offset: u64, len: usize) -> io::Result<backend::Excerpt> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let folder = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let backend = DefaultBackend::default();
    let dir = backend::Backend::open_dir(&backend, folder)?;
    backend::Backend::read_at(&backend, &dir, name, offset, len)
}

/// The list of reboot operations of this system, read once, through the
/// backend of this platform, and how ages are reckoned for the call (see
/// `crate::pending`).
pub(crate) fn pending_here() -> (crate::pending::Pending, crate::is_junk::AgeBy) {
    crate::pending::prepare(&DefaultBackend::default(), crate::pending::read_here)
}

/// The identity of what `path` names, through the backend of this
/// platform; `None` if it cannot be examined.
pub(crate) fn identity_at(path: &Path) -> Option<backend::Identity> {
    backend::Backend::stat_path(&DefaultBackend::default(), path)
        .ok()
        .map(|meta| meta.identity())
}

/// The list of reboot operations of Windows' registry, its two values
/// merged, `None` if both are absent (see `crate::pending`).
#[cfg(windows)]
pub(crate) fn pending_value() -> io::Result<Option<Vec<u16>>> {
    windows::pending_value()
}

/// The map of the devices of this Windows system to its drives and volume
/// names (see `crate::pending`).
#[cfg(windows)]
pub(crate) fn dos_devices() -> io::Result<crate::pending::Devices> {
    windows::dos_devices()
}

/// The status of what `path` names, through the backend of this platform;
/// `None` if it cannot be examined: on Windows the times of the engine
/// (`FileBasicInfo`, the change time with them), by which the
/// classification judges a file's age as a removal does (review finding
/// F5).
#[cfg(windows)]
pub(crate) fn status_at(path: &Path) -> Option<backend::Meta> {
    backend::Backend::stat_path(&DefaultBackend::default(), path).ok()
}

/// Removes the directory at `path` (or, unless `remove`, checks whether it
/// would be removed), as `judge` judges, through the backend of this
/// platform: the walk of [`remove_empty_dir`] and [`check_removable`], with
/// the platform, the options and the clock given rather than read from the
/// machine (the conformance tests run every platform's judgement so).
pub(crate) fn remove(path: &Path, judge: Judge, remove: bool) -> Result<RemoveOutcome> {
    walk::run(&DefaultBackend::default(), path, judge, remove)
}

/// [`remove`], with the list of reboot operations `pending` given (the
/// conformance cases give their own).
#[cfg(test)]
pub(crate) fn remove_listed(
    path: &Path,
    judge: Judge,
    remove: bool,
    pending: crate::pending::Pending,
) -> Result<RemoveOutcome> {
    walk::run_listed(&DefaultBackend::default(), path, judge, remove, pending)
}

/// [`clean`], with the list of reboot operations `pending` given (the
/// conformance cases give their own).
#[cfg(test)]
pub(crate) fn clean_listed(
    path: &Path,
    judge: Judge,
    remove: bool,
    pending: crate::pending::Pending,
) -> Result<crate::CleanOutcome> {
    clean::run_listed(
        &DefaultBackend::default(),
        path,
        judge,
        remove,
        pending,
        &mut |_| {},
        walk::NEVER,
    )
}

/// Cleans the directory at `path` (or, unless `remove`, checks what a
/// cleaning would remove), as `judge` judges, through the backend of this
/// platform: the walk of [`clean_dir`](crate::clean_dir) and
/// [`check_clean`](crate::check_clean), which reuses the machinery of the
/// removal (see the private module `clean`).
pub(crate) fn clean(path: &Path, judge: Judge, remove: bool) -> Result<crate::CleanOutcome> {
    clean_reporting(path, judge, remove, &mut |_| {}, walk::NEVER)
}

/// [`clean()`], telling `report` of each file as it is removed (or, in the
/// check, found removable), at once: the path given joined with the file's
/// path within the tree. The hook through which `clean-dir` prints each
/// removal as it happens, so that an interrupted cleaning has shown what it
/// removed (a minor finding of the hostile review of 0.4.0), and stopping
/// between two entries once `stop` says so (the programs' flag, set by a
/// signal: the second review); not part of the public interface.
pub(crate) fn clean_reporting(
    path: &Path,
    judge: Judge,
    remove: bool,
    report: &mut dyn FnMut(&Path),
    stop: &dyn Fn() -> bool,
) -> Result<crate::CleanOutcome> {
    clean::run(
        &DefaultBackend::default(),
        path,
        judge,
        remove,
        report,
        stop,
    )
}

/// [`remove`], stopping between two entries once `stop` says so: the hook
/// through which `remove-empty-dir` stops on a signal, a removal stopped
/// part-way being [`Incomplete`](crate::JetsamError::Incomplete) with the
/// counts of what it removed; not part of the public interface.
#[cfg(feature = "cli")]
pub(crate) fn remove_stopping(
    path: &Path,
    judge: Judge,
    remove: bool,
    stop: &dyn Fn() -> bool,
) -> Result<RemoveOutcome> {
    walk::run_stopping(&DefaultBackend::default(), path, judge, remove, stop)
}

/// Checks whether [`remove_empty_dir`] would remove the directory at
/// `path` under `options`, without changing anything, and returns what it
/// would remove.
///
/// # Errors
///
/// As [`remove_empty_dir`], except that the error is never
/// [`Incomplete`](crate::JetsamError::Incomplete).
pub fn check_removable(path: impl AsRef<Path>, options: &Options) -> Result<RemoveOutcome> {
    remove(path.as_ref(), Judge::here(*options), false)
}
