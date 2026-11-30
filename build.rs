/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The build script: validates the canonical data files in data/ and turns
 * them into static Rust tables, so that invalid data is a compile error and
 * nothing is parsed at run time.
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

//! Build script of `jetsam`.
//!
//! Reads `data/extensions.toml` and `data/filenames.toml`, validates them
//! with the very module the library's tests exercise (`src/schema.rs`), and
//! writes `$OUT_DIR/junk_data.rs`, which `src/data.rs` includes. Any defect
//! in the data stops the build with a message naming the file and entry.

/// The matching of names, shared with the library, which the schema's
/// checks across tables use.
#[path = "src/matching.rs"]
mod matching;

/// The schema module, shared with the library's unit tests.
#[path = "src/schema.rs"]
mod schema;

use std::env;
use std::fmt::Display;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

/// Prints `message` as the reason the build failed, and stops the build.
fn fail(message: impl Display) -> ! {
    eprintln!("error: jetsam data: {message}");
    process::exit(1);
}

/// Reads one data file as UTF-8 text, stopping the build if it cannot.
fn read(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|cause| fail(format!("cannot read {}: {cause}", path.display())))
}

/// Reads a directory that Cargo names in an environment variable.
fn cargo_dir(variable: &str) -> PathBuf {
    env::var_os(variable).map_or_else(
        || fail(format!("Cargo did not set {variable}")),
        PathBuf::from,
    )
}

fn main() {
    // Rebuild whenever the data or the code that validates it changes.
    println!("cargo::rerun-if-changed=data/extensions.toml");
    println!("cargo::rerun-if-changed=data/filenames.toml");
    println!("cargo::rerun-if-changed=src/schema.rs");
    println!("cargo::rerun-if-changed=src/matching.rs");

    let manifest = cargo_dir("CARGO_MANIFEST_DIR");
    let tables = schema::parse(
        &read(&manifest.join("data/extensions.toml")),
        &read(&manifest.join("data/filenames.toml")),
    )
    .unwrap_or_else(|cause| fail(cause));

    let output = cargo_dir("OUT_DIR").join("junk_data.rs");
    fs::write(&output, schema::render(&tables))
        .unwrap_or_else(|cause| fail(format!("cannot write {}: {cause}", output.display())));
}
