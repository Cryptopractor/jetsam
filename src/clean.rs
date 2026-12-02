/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * clean_dir and check_clean: the removal of the junk files of a directory,
 * and of nothing else, and what it reports.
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

//! The cleaning of a directory: [`clean_dir`] removes its junk files and
//! nothing else, and [`check_clean`] reports what it would remove.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::error::Result;
use crate::is_junk::Judge;
use crate::options::Options;

/// What a cleaning removed (or, from [`check_clean`], would remove): the
/// junk files, each named as the path given joined with its path within the
/// tree, in the order in which the cleaning met them (depth first, in the
/// bytewise order of the names, ordinary entries before companions and
/// describers in each folder). No directory is ever removed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CleanOutcome {
    /// The files removed (or that would be).
    pub removed: Vec<PathBuf>,
    /// Whether the unsafe option was given and suspended: on Windows, the
    /// list of the files to rename or delete at the next restart could not
    /// be read, and while it cannot, only safe junk goes (the decisions on
    /// the review of 2nd December 2026); files that the option would have
    /// removed were kept.
    pub unsafe_suspended: bool,
}

impl CleanOutcome {
    /// The number of files removed (or that would be).
    #[must_use]
    pub fn files_removed(&self) -> usize {
        self.removed.len()
    }
}

impl fmt::Display for CleanOutcome {
    /// Describes the count in words, such as `1 file` or `3 files`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.files_removed();
        let files = if count == 1 { "file" } else { "files" };
        write!(formatter, "{count} {files}")
    }
}

/// Removes the junk files of the directory at `path`, under `options`, and
/// nothing else: **no directory is ever removed**, the target included,
/// even an empty one.
///
/// - The target must be a directory, and is refused as
///   [`remove_empty_dir`](crate::remove_empty_dir) refuses its target: an
///   unsafe folder in any ASCII spelling of its name or by a folder
///   pattern, by its identity, or a folder inside an unsafe folder. The
///   root of a drive, a share or a volume (`E:\`, `\\server\share\`) is
///   cleaned like any folder; only the root of the system is refused (`/`
///   on Unix, and the root of the drive that holds Windows), where a
///   recursive cleaning would sweep the operating system.
/// - Without [`Options::recursive`], only the target's own entries are
///   judged: no subfolder is entered, junk folders included.
/// - With it, every subfolder is entered, except unsafe folders (never
///   entered, but inside a junk folder), folders on another device or mount
///   (never crossed into), and links and junctions (never followed). Inside
///   a junk folder (`__pycache__`) met below the target every file is
///   removed, at any depth, whatever its name, and every folder entered and
///   kept, one named like an unsafe folder included; a junk folder named as
///   the target is judged entry by entry, like any target. A describer
///   (`.DS_Store`; the folders `.AppleDouble` and `@eaDir`) is judged whole:
///   it goes only once every other entry of its folder is gone or junk (a
///   junk file whose deletion failed counts as junk) and the folder holds
///   no other subfolder (which stays, and may be described); a describer
///   folder that goes so is emptied of its files and kept.
/// - Elsewhere a file is judged as [`is_junk_file`](crate::is_junk_file)
///   judges it: by its name, its age where a rule judges age (`.tmp`), the
///   [`Options::allow_unsafe`] option, the file a companion accompanies,
///   and the platform (on macOS `.DS_Store` and `._NAME` keep their
///   protection; on every other platform `.DS_Store` is plain junk, and a
///   `._NAME` beside a file that stays goes only once it has been left
///   alone for more than ten minutes and holds no resource fork with
///   content). A `._NAME` beside a folder stays, as every folder does; so
///   does the companion of a file on Windows' list of reboot operations.
/// - The target is refused if it is a root of the system under another path,
///   by its identity: a Linux bind mount of `/`, or on macOS the root of the
///   data volume, `/System/Volumes/Data`.
/// - The target is refused if it is, or lies inside, a folder of the
///   operating system or of installed software, compared by identity and by
///   canonical path (`C:\Windows`, `C:\Program Files` and `C:\ProgramData`
///   as Windows and its environment name them; `/System`, `/Library`, `/usr`,
///   `/private` but for the users' temporary folders, `/Applications` and
///   `/opt` on macOS; `/usr`, `/etc`, `/var` and the like on Linux: the
///   lists are in the README), and a folder with the identity of one of them
///   is never entered.
///
/// # On failure
///
/// The cleaning carries on: a file that cannot be removed is skipped, a
/// folder that cannot be entered is skipped, a folder that moved or was
/// replaced while the cleaning was inside it is never entered again (its
/// failure says "it was moved or replaced while it was being cleaned"), and
/// the cleaning goes on everywhere else; each file is removed or untouched,
/// never half-removed. If anything failed, the result is
/// [`JetsamError::IncompleteClean`](crate::JetsamError::IncompleteClean),
/// which holds what was removed and every failure with its path and cause.
/// This differs deliberately from [`remove_empty_dir`](crate::remove_empty_dir),
/// which stops at its first unforeseen failure.
///
/// # Guarantees
///
/// Nothing that is not junk is ever removed, and no directory at all: every
/// entry is examined relative to its folder's handle, never following a
/// link, and judged again as it is removed; nothing is deleted in a folder
/// that has left the tree. See the README for the remaining window.
///
/// # Errors
///
/// - [`NotFound`](crate::JetsamError::NotFound): nothing exists at `path`;
/// - [`NotADirectory`](crate::JetsamError::NotADirectory): `path` is not a
///   directory (a symbolic link to one is not one);
/// - [`ContainsNonJunk`](crate::JetsamError::ContainsNonJunk): the target
///   is, or lies inside, a folder listed as unsafe; nothing was removed;
/// - [`Io`](crate::JetsamError::Io): the target is the root of the system,
///   or is, or lies inside, a folder of the operating system or of
///   installed software, or could not be opened or listed; nothing was
///   removed;
/// - [`IncompleteClean`](crate::JetsamError::IncompleteClean): the cleaning
///   met failures, and went on.
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use jetsam::Options;
///
/// let scratch = tempfile::tempdir()?;
/// let folder = scratch.path().join("project");
/// std::fs::create_dir_all(folder.join("__pycache__"))?;
/// std::fs::write(folder.join("notes.txt"), b"")?;
/// std::fs::write(folder.join("draft.temp"), b"")?;
/// std::fs::write(folder.join("__pycache__").join("a.cpython-312.pyc"), b"")?;
///
/// // The target's own files alone: the junk folder is not entered.
/// let flat = jetsam::clean_dir(&folder, &Options::new())?;
/// assert_eq!(flat.to_string(), "1 file");
/// // Recursive: every file of the junk folder goes, and the folder stays.
/// let deep = jetsam::clean_dir(&folder, &Options::new().recursive(true))?;
/// assert_eq!(deep.removed, [folder.join("__pycache__").join("a.cpython-312.pyc")]);
/// assert!(folder.join("__pycache__").is_dir() && folder.join("notes.txt").exists());
/// # Ok(())
/// # }
/// ```
pub fn clean_dir(path: impl AsRef<Path>, options: &Options) -> Result<CleanOutcome> {
    crate::remove_empty::clean(path.as_ref(), Judge::here(*options), true)
}

/// Checks what [`clean_dir`] would remove from the directory at `path`
/// under `options`, removing nothing: it walks the same way, and reports
/// the files that would be removed and every failure that can be predicted
/// (a folder that this process may not write, in the system's words; flags,
/// sticky directories, access control lists, and on Windows the refusals
/// that the check of a removal predicts). It opens, reads and closes, and
/// never asks the system to delete, mark or write anything; off macOS it
/// reads the `._NAME` files that their content may release, as the
/// cleaning reads them.
///
/// # Errors
///
/// As [`clean_dir`]; [`IncompleteClean`](crate::JetsamError::IncompleteClean)
/// holds the files that would be removed and the failures predicted.
pub fn check_clean(path: impl AsRef<Path>, options: &Options) -> Result<CleanOutcome> {
    crate::remove_empty::clean(path.as_ref(), Judge::here(*options), false)
}

#[cfg(test)]
mod tests {
    //! Tests of the outcome of a cleaning.

    use super::*;

    /// The outcome counts its files, in words with the number they need.
    #[test]
    fn outcomes_count_their_files() {
        let mut outcome = CleanOutcome::default();
        assert_eq!(outcome.to_string(), "0 files");
        outcome.removed.push(PathBuf::from("a"));
        assert_eq!(
            (outcome.files_removed(), outcome.to_string()),
            (1, "1 file".to_owned())
        );
        outcome.removed.push(PathBuf::from("b"));
        assert_eq!(outcome.to_string(), "2 files");
    }
}
