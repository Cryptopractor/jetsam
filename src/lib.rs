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
//! The crate is being assembled step by step; its public interface appears
//! in the commits that follow the scaffold.

pub mod data;

/// The schema of the data files, shared with the build script; compiled
/// into the library only for its tests.
#[cfg(test)]
mod schema;
