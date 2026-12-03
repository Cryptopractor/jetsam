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

//! `is-junk-file [--explain] [--unsafe] PATH`: prints `true` and exits with
//! 0 if the file is junk, prints `false` and exits with 1 if it is not, and
//! reports an error and exits with 2 if the path does not exist, is not a
//! regular file, or cannot be examined. With `--unsafe`, a file whose name
//! only overridable unsafe rules match is junk too.
//!
//! The path in an error on standard error is escaped by
//! `cli::escape_path`: a control character in a name, a line or paragraph
//! separator, a bidirectional control, or whatever in it is not valid text,
//! never reaches the terminal as it is, so that no name can forge a line of
//! a message, reorder it, or drive the terminal.
//!
//! The exit status is the answer: if the answer cannot be written to
//! standard output (a closed pipe, a full disk), that is reported on
//! standard error, with the answer, and the status stays that of the
//! answer.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, Parser};
use jetsam::Options;
use jetsam::cli::{self, Grouping, exit};

/// The name of the program, which every message of its own on standard
/// error begins with (a usage error, which clap reports, begins with
/// `error:` instead).
const PROGRAM: &str = "is-junk-file";

/// What `-h` prints above the usage.
const ABOUT: &str = "\
Say whether a file is junk that can safely be deleted: print true (status 0)
or false (status 1). --help says exactly what counts as junk.";

/// What `--help` prints above the usage: what the answer means and how a
/// name is decided, in full, since a person may delete what this program
/// calls junk.
const LONG_ABOUT: &str = "\
Say whether the file PATH is junk that can safely be deleted: print true and
exit with 0 if it is, print false and exit with 1 if it is not.

Only a regular file can be junk. A symbolic link is never followed, and is
never junk whatever its name; a directory, a link or a device is an error
(status 2), as is a path that does not exist or cannot be examined.

Junk is decided by name, from the canonical data of jetsam; the contents of
a file are read in one case alone, a ._NAME off macOS (below):

  1. A name listed exactly decides alone: Thumbs.db and desktop.ini are
     junk, .VolumeIcon.icns is not.
  2. Otherwise any pattern or extension listed as not safe that matches the
     name decides: the file is not junk. Many are listed so, *.bak, *.log
     and *.lock among them. A .tmp file is judged by its age: junk once
     older than 30 days (2 days with --unsafe), since a younger one may be
     the working file of a running program, a library that an installer
     staged, or after a crash the only copy of a document. Its age is the
     time since it was last modified (a copy keeps that time). On Windows
     a file on the system's list of files to rename or delete at the next
     restart is never junk, whatever its name or age.
  3. Otherwise a pattern or extension listed as safe makes it junk: *.temp
     and *.crdownload, for example.
  4. A name that matches no rule is not junk.

Two kinds of junk depend on what lies beside the file:

  - A companion, ._NAME, which macOS writes beside NAME to hold its extended
    attributes and resource fork, is junk once NAME is gone or is junk
    itself. On macOS it is not junk otherwise. On every other platform it
    is junk beside a NAME that stays too, if it holds no resource fork with
    content (none, an empty one, or the blank one that macOS writes) and
    nothing has touched it for more than ten minutes, since Samba writes a
    fork after the header. A ._NAME that cannot be read with certainty is
    not junk, nor is the companion of a file that Windows lists to rename
    or delete at its next restart. A ._NAME that an unsafe rule matches
    too (an old ._report.tmp) is junk only if that rule lets it go and it
    is junk as a companion as well.
  - A describer, .DS_Store, which holds metadata about the other entries of
    its folder (Finder comments, for example), is junk on macOS only once
    everything else in its folder is gone or is junk; on every other
    platform, where only a Mac would read it, it is plain junk.

When what lies beside such a file cannot be examined, it is not junk.

With --unsafe, a file whose name only overridable unsafe rules match is junk
too: a temporary or backup copy (*.bak, NAME.EXT~) whose loss is that of the
copy alone. A name that any other unsafe rule also matches is still not junk.";

/// What `--help` prints after the options, before the version and licence.
const EXIT_STATUS: &str = "\
Exit status:
  0  the file is junk (true)
  1  the file is not junk (false)
  2  PATH does not exist, is not a regular file or cannot be examined, or a
     usage error

The answer goes to standard output, errors to standard error. In every path
printed, control characters, line and paragraph separators, bidirectional
controls and whatever is not valid text are escaped (\\n, \\r, \\t, \\xHH,
\\u{...}), and a backslash that would begin an escape is doubled, so that no
name can break a line, reorder it, or drive the terminal. If the
answer cannot be written (a closed pipe, a full disk), that is said on
standard error, with the answer, and the exit status is still that of the
answer.";

// The help of --explain. clap is built without its wrap_help feature, so it
// prints these as they are: the short one fits beside the option names in
// 80 columns, and the lines of the long one fit in 80 columns after clap's
// indentation of ten spaces.

/// What `-h` says of `--explain`.
const EXPLAIN_HELP: &str = "Also print the rule that decided, and why";

/// What `--help` says of `--explain`.
const EXPLAIN_LONG_HELP: &str = "\
Explain the verdict: print, on a second line, the rule that decided
it, its category, what the verdict means (safe to delete, not safe
to delete, or kept until a condition is met) and the note of the
rule, which says why. A file that Windows lists to rename or delete
at its next restart is kept until then, whatever its name: the line
says so.";

/// What `-h` says of `--unsafe`.
const UNSAFE_HELP: &str = "Count overridable unsafe files (*.bak, NAME.EXT~) as junk";

/// What `--help` says of `--unsafe`.
const UNSAFE_LONG_HELP: &str = "\
Also count as junk a file whose name only overridable unsafe rules
match: a temporary or backup copy (*.bak, NAME.EXT~), whose loss is
that of the copy alone, and a .tmp file older than 2 days. A name
that any unsafe rule that is not overridable also matches is still
not junk (.#notes.bak, an Emacs lock; .notes.txt.un~, the undo
history of Vim), and an exact file name decides alone. On Windows,
while the list of files to rename or delete at the next restart
cannot be read, the option is suspended, and --explain says so.";

/// The arguments of `is-junk-file`. The help texts are the constants
/// [`ABOUT`], [`LONG_ABOUT`] and [`EXIT_STATUS`] rather than this comment,
/// so that they can be laid out exactly.
#[derive(Debug, Parser)]
#[command(
    name = PROGRAM,
    version = cli::VERSION,
    disable_version_flag = true,
    about = ABOUT,
    long_about = LONG_ABOUT,
    after_help = cli::AFTER_HELP,
    after_long_help = cli::with_licence(EXIT_STATUS)
)]
struct Arguments {
    /// The file to check.
    path: PathBuf,

    /// Explain the verdict on a second line (see [`EXPLAIN_HELP`] and
    /// [`EXPLAIN_LONG_HELP`]).
    #[arg(short, long, help = EXPLAIN_HELP, long_help = EXPLAIN_LONG_HELP)]
    explain: bool,

    /// Count overridable unsafe files as junk (see [`UNSAFE_HELP`] and
    /// [`UNSAFE_LONG_HELP`]). `unsafe` is a reserved word of Rust, hence the
    /// name of the field.
    #[arg(long = "unsafe", help = UNSAFE_HELP, long_help = UNSAFE_LONG_HELP)]
    allow_unsafe: bool,

    /// Print the version, licence and warranty disclaimer, and exit.
    #[arg(short = 'v', long = "version", action = ArgAction::Version)]
    version: Option<bool>,
}

/// Answers the question for the path given, and exits with the status that
/// carries the answer.
fn main() -> ExitCode {
    // clap prints help or version and exits 0, or reports a usage error and
    // exits 2, before this line is reached.
    let arguments = Arguments::parse();
    // The classification under the options (rather than is_junk_file)
    // tells a definite "no" apart from "cannot say", which need different
    // exit statuses.
    let options = Options::new().allow_unsafe(arguments.allow_unsafe);
    match cli::classify_suspended(&arguments.path, &options) {
        Ok((verdict, suspended)) => {
            // The answer on standard output, for scripts: "true" or "false",
            // and with --explain the rule on a second line. It is written in
            // one piece, so that a failure to write it is reported once.
            let mut answer = verdict.is_junk().to_string();
            if arguments.explain {
                answer.push('\n');
                answer.push_str(&cli::explain(verdict));
                // An overridable rule's explanation speaks of the option,
                // which may be suspended.
                answer.push_str(&cli::suspension_suffix(suspended));
            }
            cli::print_answer(PROGRAM, &answer);
            // The status is the answer whether or not it could be printed.
            ExitCode::from(if verdict.is_junk() {
                exit::POSITIVE
            } else {
                exit::NEGATIVE
            })
        }
        Err(error) => {
            // Not found, not a regular file, or not examinable: an error on
            // standard error, named after the program, and status 2.
            cli::print_message(
                PROGRAM,
                &format!(
                    "error: {}",
                    cli::render_error(&error, Grouping::from_environment())
                ),
            );
            ExitCode::from(exit::ERROR)
        }
    }
}
