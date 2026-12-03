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
//! *safe* to delete, under every common meaning of the name. A name that
//! matches an unsafe rule is not junk, but where its unsafe rules
//! themselves let the file go: with the unsafe option
//! ([`Options::allow_unsafe`]), a file that only overridable rules match;
//! and a file that a rule judges by its age once it is old enough (`.tmp`,
//! after 30 days, or 2 with the option: see
//! [`Rule::junk_after_hours`](data::Rule::junk_after_hours)).
//!
//! ```
//! use jetsam::{classify_name, is_junk_name, NameVerdict, Options};
//!
//! let options = Options::new();
//! assert!(is_junk_name("setup.exe.crdownload", &options));
//! // After a crash, a .tmp file can be the only copy of a Word document.
//! assert!(!is_junk_name("~WRD0001.tmp", &options));
//! assert!(is_junk_name("Thumbs.db", &options));
//! // Lock files are listed, but never safe: Cargo.lock is not junk.
//! assert!(matches!(classify_name("Cargo.lock"), NameVerdict::Unsafe(_)));
//! // A backup is not safe either, but it is overridable: the unsafe
//! // option, and nothing else, counts it as junk.
//! assert!(!is_junk_name("report.bak", &options));
//! assert!(is_junk_name("report.bak", &options.allow_unsafe(true)));
//! ```
//!
//! # Options
//!
//! Every function that takes options takes one [`Options`], built with
//! methods: [`recursive`](Options::recursive) (descend into subfolders) and
//! [`allow_unsafe`](Options::allow_unsafe) (count as junk the files that
//! only overridable unsafe rules match: temporary and backup copies that a
//! person may decide not to need; never a folder). Both are off by
//! default.
//!
//! # Files and trees
//!
//! [`is_junk_file`] asks the question of a file on disk, where only a regular
//! file can be junk and symbolic links are never followed; [`classify`] says
//! why. [`remove_empty_dir`] removes a directory, or with
//! [`recursive`](Options::recursive) a whole tree, when everything in it is
//! junk, and [`check_removable`] reports what it would remove without
//! changing anything:
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use jetsam::{JetsamError, NonJunkReason, Options};
//!
//! let scratch = tempfile::tempdir()?;
//! let tree = scratch.path().join("Holiday");
//! std::fs::create_dir_all(tree.join("raw"))?;
//! std::fs::write(tree.join(".DS_Store"), b"")?;
//! std::fs::write(tree.join("raw").join("Thumbs.db"), b"")?;
//!
//! // Without recursion the subdirectory blocks the removal; nothing is removed.
//! let refused = jetsam::remove_empty_dir(&tree, &Options::new()).unwrap_err();
//! assert!(matches!(
//!     refused,
//!     JetsamError::ContainsNonJunk { reason: NonJunkReason::Subdirectory, .. }
//! ));
//!
//! let recursive = Options::new().recursive(true);
//! assert_eq!(jetsam::check_removable(&tree, &recursive)?.to_string(), "2 directories, 2 files");
//! jetsam::remove_empty_dir(&tree, &recursive)?;
//! assert!(!tree.exists());
//! # Ok(())
//! # }
//! ```
//!
//! # Cleaning
//!
//! [`clean_dir`] removes the junk files of a directory, or with
//! [`recursive`](Options::recursive) of a whole tree, and nothing else: no
//! directory is ever removed, the target included. In a junk folder
//! (`__pycache__`) met inside the target every file goes and every folder
//! stays, a folder named like an unsafe one included; anywhere else unsafe
//! folders are never entered, and a junk folder named as the target is
//! judged entry by entry. On macOS a `.DS_Store` beside files that stay is
//! kept, since it holds the only copy of their Finder comments that the
//! Finder reads; on every other platform it goes. Unlike a removal, a
//! cleaning carries on past failures and reports every one at the end
//! ([`JetsamError::IncompleteClean`]); [`check_clean`] reports what it
//! would remove.
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use jetsam::Options;
//!
//! let scratch = tempfile::tempdir()?;
//! let project = scratch.path().join("project");
//! std::fs::create_dir_all(project.join("src").join("__pycache__"))?;
//! std::fs::write(project.join("src").join("main.py"), b"")?;
//! std::fs::write(project.join("src").join("__pycache__").join("main.cpython-312.pyc"), b"")?;
//!
//! let cleaned = jetsam::clean_dir(&project, &Options::new().recursive(true))?;
//! assert_eq!(cleaned.to_string(), "1 file");
//! assert!(project.join("src").join("__pycache__").is_dir());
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
//! - `cli` (default): the programs `is-junk-file`, `remove-empty-dir` and
//!   `clean-dir`.
//!   Without it (`default-features = false`) the crate does not depend on
//!   `clap`.

mod age;
mod appledouble;
mod clean;
#[cfg(feature = "cli")]
#[doc(hidden)]
pub mod cli;
pub mod data;
mod error;
mod escape;
mod is_junk;
mod matching;
mod options;
mod pending;
mod remove_empty;

/// The schema of the data files, shared with the build script; compiled
/// into the library only for its tests.
#[cfg(test)]
mod schema;

/// The tests that span the modules of the crate: the conformance cases
/// shared with the Python package.
#[cfg(test)]
mod tests;

pub use clean::{CleanOutcome, check_clean, clean_dir};
pub use error::{JetsamError, NonJunkReason, Result};
pub use is_junk::{
    FileKind, NameVerdict, classify, classify_directory_name, classify_name, is_junk_file,
    is_junk_name,
};
pub use options::Options;
pub use remove_empty::{RemoveOutcome, check_removable, remove_empty_dir};
