/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The command-line program remove-empty-dir: removes a directory tree that
 * holds nothing but junk.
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

//! `remove-empty-dir [-r] [-n] PATH`: removes the directory if it holds
//! nothing but junk. Exits with 0 when it was removed (or, with
//! `--dry-run`, would be), 1 when it holds something that is not junk
//! (nothing is removed), 2 on any other error (nothing is removed), and 3
//! when a removal began and stopped part-way (only junk was removed).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, Parser};
use jetsam::cli::{self, Grouping, exit};

/// Remove a directory if it holds nothing but junk files.
///
/// Junk files are regular files whose names match a rule of the canonical
/// data that is marked safe. Nothing that is not junk is ever removed: the
/// whole tree is checked first, and every entry is checked again as it is
/// removed. Symbolic links are never followed.
#[derive(Debug, Parser)]
#[command(
    name = "remove-empty-dir",
    version = cli::VERSION,
    disable_version_flag = true,
    after_help = cli::AFTER_HELP
)]
struct Arguments {
    /// The directory to remove.
    path: PathBuf,

    /// Descend into subdirectories: remove the whole tree if every
    /// directory in it holds only junk.
    #[arg(short, long)]
    recursive: bool,

    /// Check only: report what would be removed, and remove nothing.
    #[arg(short = 'n', long)]
    dry_run: bool,

    /// Print the version, the licence and the warranty disclaimer, and
    /// exit.
    #[arg(short = 'v', long = "version", action = ArgAction::Version)]
    version: Option<bool>,
}

fn main() -> ExitCode {
    // clap handles -h, -v and usage errors (status 2) itself.
    let arguments = Arguments::parse();
    // Counts are printed with the thousand separator of the locale.
    let grouping = Grouping::from_environment();
    // A dry run is exactly the removal's first phase, which changes nothing.
    let result = if arguments.dry_run {
        jetsam::check_removable(&arguments.path, arguments.recursive)
    } else {
        jetsam::remove_empty_dir(&arguments.path, arguments.recursive)
    };
    match result {
        Ok(removed) => {
            let verb = if arguments.dry_run {
                "would remove"
            } else {
                "removed"
            };
            println!("{verb} {}", cli::outcome(removed, grouping));
            ExitCode::from(exit::POSITIVE)
        }
        Err(error) => {
            // A refusal is reported as "not removed" (status 1); anything else
            // as an error (2), or as a removal that stopped part-way (3).
            let status = cli::exit_code(&error);
            let label = if status == exit::NEGATIVE {
                "not removed"
            } else {
                "error"
            };
            eprintln!(
                "remove-empty-dir: {label}: {}",
                cli::render_error(&error, grouping)
            );
            ExitCode::from(status)
        }
    }
}
