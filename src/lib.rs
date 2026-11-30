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
//! contain nothing else.
//!
//! The decision rests on one canonical, reviewed data source of junk
//! extensions, exact file names and name patterns, shared with the Python
//! package `junk-cleaner` (see [`data`]). Every rule says whether a match is
//! *safe* to delete; a name that matches an unsafe rule is never junk.
//!
//! ```
//! use jetsam::{classify_name, is_junk_name, NameVerdict};
//!
//! assert!(is_junk_name("~download.tmp"));
//! assert!(is_junk_name("Thumbs.db"));
//! // Lock files are listed, but never safe: Cargo.lock is not junk.
//! assert!(matches!(classify_name("Cargo.lock"), NameVerdict::Unsafe(_)));
//! ```
//!
//! [`is_junk_file`] asks the same question of a file on disk, where only a
//! regular file can be junk and symbolic links are never followed.

#[cfg(feature = "cli")]
#[doc(hidden)]
pub mod cli;
pub mod data;
mod error;
mod is_junk;
mod remove_empty;

/// The schema of the data files, shared with the build script; compiled
/// into the library only for its tests.
#[cfg(test)]
mod schema;

pub use error::{JetsamError, NonJunkReason, Result};
pub use is_junk::{FileKind, NameVerdict, classify, classify_name, is_junk_file, is_junk_name};
pub use remove_empty::{RemoveOutcome, check_removable, remove_empty_dir};
