/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The command-line program is-junk-file: says whether a file is junk.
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

//! `is-junk-file PATH`: prints `true` and exits with 0 if the file is junk,
//! prints `false` and exits with 1 if it is not, and reports an error and
//! exits with 2 if the path does not exist, is not a regular file, or
//! cannot be examined.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, Parser};
use jetsam::cli::{self, Grouping, exit};

/// Check whether a file is a junk file that can safely be deleted.
///
/// A file is junk if it is a regular file (never a symbolic link) whose
/// name matches a rule of the canonical data that is marked safe.
#[derive(Debug, Parser)]
#[command(
    name = "is-junk-file",
    version = cli::VERSION,
    disable_version_flag = true,
    after_help = cli::AFTER_HELP
)]
struct Arguments {
    /// The file to check.
    path: PathBuf,

    /// Explain the verdict: print the rule that decided it on a second
    /// line.
    #[arg(short, long)]
    explain: bool,

    /// Print the version, the licence and the warranty disclaimer, and
    /// exit.
    #[arg(short = 'v', long = "version", action = ArgAction::Version)]
    version: Option<bool>,
}

fn main() -> ExitCode {
    // clap prints help or version and exits 0, or reports a usage error and
    // exits 2, before this line is reached.
    let arguments = Arguments::parse();
    // classify (rather than is_junk_file) tells a definite "no" apart from
    // "cannot say", which need different exit statuses.
    match jetsam::classify(&arguments.path) {
        Ok(verdict) => {
            // The answer on standard output, for scripts: "true" or "false".
            println!("{}", verdict.is_junk());
            if arguments.explain {
                println!("{}", cli::explain(verdict));
            }
            ExitCode::from(if verdict.is_junk() {
                exit::POSITIVE
            } else {
                exit::NEGATIVE
            })
        }
        Err(error) => {
            // Not found, not a regular file, or not examinable: an error on
            // standard error, named after the program, and status 2.
            eprintln!(
                "is-junk-file: error: {}",
                cli::render_error(&error, Grouping::from_environment())
            );
            ExitCode::from(exit::ERROR)
        }
    }
}
