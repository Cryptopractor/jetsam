/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The crate root: the documentation of the crate and its public interface.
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

//! # jetsam
//!
//! Detect junk and temporary files by name, and remove directory trees that
//! contain nothing else — without ever deleting anything that is not junk.
//!
//! The decision rests on one canonical, reviewed data source of junk
//! extensions, exact file names and name patterns, shared with the Python
//! package `junk-cleaner` (see [`data`]). Every rule says whether a match is
//! *safe* to delete, under every common meaning of the name; a name that
//! matches an unsafe rule is never junk.
//!
//! ```
//! use jetsam::{classify_name, is_junk_name, NameVerdict};
//!
//! assert!(is_junk_name("setup.exe.crdownload"));
//! // After a crash, a .tmp file can be the only copy of a Word document.
//! assert!(!is_junk_name("~WRD0001.tmp"));
//! assert!(is_junk_name("Thumbs.db"));
//! // Lock files are listed, but never safe: Cargo.lock is not junk.
//! assert!(matches!(classify_name("Cargo.lock"), NameVerdict::Unsafe(_)));
//! ```
//!
//! # Files and trees
//!
//! [`is_junk_file`] asks the question of a file on disk, where only a regular
//! file can be junk and symbolic links are never followed; [`classify`] says
//! why. [`remove_empty_dir`] removes a directory, or with `recursive` a whole
//! tree, when everything in it is junk, and [`check_removable`] reports what
//! it would remove without changing anything:
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use jetsam::{JetsamError, NonJunkReason};
//!
//! let scratch = tempfile::tempdir()?;
//! let tree = scratch.path().join("Holiday");
//! std::fs::create_dir_all(tree.join("raw"))?;
//! std::fs::write(tree.join(".DS_Store"), b"")?;
//! std::fs::write(tree.join("raw").join("Thumbs.db"), b"")?;
//!
//! // Without recursion the subdirectory blocks the removal; nothing is removed.
//! let refused = jetsam::remove_empty_dir(&tree, false).unwrap_err();
//! assert!(matches!(
//!     refused,
//!     JetsamError::ContainsNonJunk { reason: NonJunkReason::Subdirectory, .. }
//! ));
//!
//! assert_eq!(jetsam::check_removable(&tree, true)?.to_string(), "2 directories, 2 files");
//! jetsam::remove_empty_dir(&tree, true)?;
//! assert!(!tree.exists());
//! # Ok(())
//! # }
//! ```
//!
//! # Guarantees
//!
//! A removal checks the whole tree before removing anything, then checks
//! every entry again as it removes it, through directory handles (on Unix
//! and on Windows) so that it can never be redirected outside the tree by
//! a directory swapped for a link or a junction. Nothing that is not
//! junk is ever removed; a tree that does not change is removed all or
//! nothing; a removal that the tree's changes stop part-way reports
//! [`JetsamError::Incomplete`] with what it removed.
//!
//! # Features
//!
//! - `cli` (default): the programs `is-junk-file` and `remove-empty-dir`.
//!   Without it (`default-features = false`) the crate does not depend on
//!   `clap`.

#[cfg(feature = "cli")]
#[doc(hidden)]
pub mod cli;
pub mod data;
mod error;
mod is_junk;
mod matching;
mod remove_empty;

/// The schema of the data files, shared with the build script; compiled
/// into the library only for its tests.
#[cfg(test)]
mod schema;

pub use error::{JetsamError, NonJunkReason, Result};
pub use is_junk::{
    FileKind, NameVerdict, classify, classify_directory_name, classify_name, is_junk_file,
    is_junk_name,
};
pub use remove_empty::{RemoveOutcome, check_removable, remove_empty_dir};
