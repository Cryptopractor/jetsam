/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The command-line program clean-dir: removes the junk files of a directory,
 * and nothing else.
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

//! `clean-dir [-r] [-n] [--unsafe] PATH`: removes the junk files of the
//! directory, or with `-r` of the whole tree below it, and never a
//! directory. Prints each file removed (or, with `--dry-run`, that would
//! be) as it goes, so that an interrupted cleaning has shown what it
//! removed, then their count, and exits with 0 when the cleaning met no
//! failure,
//! 1 when PATH is refused (it is, or lies inside, an unsafe folder; nothing
//! is removed), 2 on any other error before the cleaning began (nothing is
//! removed), and 3 when the cleaning met failures and carried on (every
//! failure is printed on standard error; only junk was removed).
//!
//! Every path printed, on standard output or in a message on standard
//! error, is escaped by `cli::escape_path`: a control character in a name,
//! a line or paragraph separator, a bidirectional control, or whatever in
//! it is not valid text, never reaches the terminal as it is, so that no
//! name can forge a line of the report, reorder it, or drive the terminal.
//! SIGINT (Ctrl+C), SIGTERM and SIGHUP stop the cleaning between two
//! removals (`cli::Interruption`): every file removed has been printed, the
//! count is printed, and the program exits with 128 and the signal's
//! number.
//!
//! The exit status is that of the cleaning: if the result cannot be
//! written to standard output (a closed pipe, a full disk), that is
//! reported on standard error, with the result, and the status does not
//! change, since the cleaning has already happened.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, Parser};
use jetsam::cli::{self, Grouping, exit};
use jetsam::{JetsamError, Options};

/// The name of the program, which every message of its own on standard
/// error begins with (a usage error, which clap reports, begins with
/// `error:` instead).
const PROGRAM: &str = "clean-dir";

/// What `-h` prints above the usage. The `.DS_Store` of a Mac is named here
/// too, since a person who expected it to go will look here first.
const ABOUT: &str = "\
Remove the junk files of a directory, or with -r of a whole tree, and never a
directory. On a Mac a .DS_Store beside files that stay is kept: it holds the
only copy of their Finder comments that the Finder reads. --help says why,
and what counts as junk.";

/// What `--help` prints above the usage: what is removed, in full, since
/// this program deletes files, and first of all why a `.DS_Store` stays on
/// a Mac (the owner's decision 7 of 2nd December 2026).
const LONG_ABOUT: &str = "\
Remove the junk files of the directory PATH and nothing else: no directory is
ever removed, PATH included, even an empty one. Without --recursive only the
entries directly in PATH are judged, and no folder is entered.

Why clean-dir on a Mac keeps a .DS_Store beside files that stay:
  A .DS_Store holds the view settings of its folder (icon positions, sort
  order, window size) and the Finder comments of the files and folders in
  it, and it is the only copy of those comments that the Finder reads. A
  second copy of each comment stays in the extended attribute
  com.apple.metadata:kMDItemFinderComment of its file, but the Finder does
  not read it: delete the .DS_Store, and the comments are gone from the
  Finder. So on a Mac a .DS_Store goes only once everything else in its
  folder is gone or is junk (a junk file that could not be deleted counts
  as junk) and the folder holds no subfolder. On every other platform,
  where only a Mac would read it, a .DS_Store is plain junk and always goes.

Junk is decided as remove-empty-dir and is-junk-file decide it, from the
canonical data of jetsam:

  - A regular file whose exact name is listed as safe to delete (Thumbs.db,
    desktop.ini), or whose name matches a safe pattern or a safe extension
    (*.temp, *.crdownload) and nothing that is listed as not safe. Many
    names are listed as not safe and never go, *.bak, *.log and *.lock
    among them, since they can hold the only copy of something.
  - A .tmp file older than 30 days (2 days with --unsafe). A younger one
    may be the working file of a running program, a library that an
    installer staged, or after a crash the only copy of a document. Its
    age is the time since it was last modified (a copy keeps that time);
    the time it was last read does not count. On Windows a file on the
    system's list of files to rename or delete at the next restart is
    never junk, whatever its name or age.
  - A companion, ._NAME, which macOS writes beside NAME to hold its
    extended attributes and resource fork, once NAME is gone or is junk.
    On every other platform it goes beside a NAME that stays too, if it
    holds no resource fork with content (none, an empty one, or the blank
    one that macOS writes) and nothing has touched it for more than ten
    minutes, since Samba writes a fork after the header. It is the one
    file whose contents are read, and one that cannot be read with
    certainty stays; so does the companion of a folder, since every
    folder stays, and that of a file that Windows lists to rename or
    delete at its next restart.
  - A .DS_Store, as above.
  - With --unsafe, a file whose name only overridable unsafe rules match:
    a temporary or backup copy (*.bak, NAME.EXT~), whose loss is that of
    the copy alone. A name that any other unsafe rule also matches stays.

With --recursive every folder in the tree is entered, except a folder listed
as not safe (.Trashes, .Spotlight-V100, the Linux Trash of any user,
.Trash-1001), in any ASCII case of its name, which is never entered unless
it lies inside a junk folder (below); a folder on another file system, which
is never crossed into; and a symbolic link, which is never followed. In a
junk folder (__pycache__, .mypy_cache) met inside PATH every file goes,
whatever its name, at any depth, and every folder is entered and stays, one
named like an unsafe folder included. A describer folder (.AppleDouble,
@eaDir) is emptied, and kept, only once everything else beside it goes and
its folder holds no other subfolder; otherwise it is not entered. Named as
PATH, a junk or describer folder is judged entry by entry, like any other.
PATH itself is refused if it is, or lies inside, a folder listed as not
safe.

PATH may be the root of a drive, a share or a volume (E:\\, a USB stick,
\\\\server\\share\\), which is cleaned like any folder and never removed. Only
the root of the system is refused: / on Unix, and on Windows the root of
the drive that holds Windows, however it is written, where a recursive
cleaning would sweep the operating system; and so is any other path to it
(a bind mount of /) or to the volume that holds the data of macOS
(/System/Volumes/Data).

PATH is refused too, a root as any folder, if it is, or lies inside, a
folder of the operating system or of installed software, found by its
identity whatever the path to it: on Windows the folder of Windows, Program
Files, Program Files (x86), Program Files (Arm) and ProgramData; on macOS
/System, /Library, /usr, /bin, /sbin, /private (but for the users'
temporary folders /private/tmp, /private/var/tmp and /private/var/folders),
/Applications, /opt and /pkg; on Linux /usr, /bin, /sbin, /lib, /lib32,
/lib64, /libx32, /etc, /boot, /opt, /var, /proc, /sys, /dev and /run (but
for /run/media, /run/user, /var/home, /var/mnt and /var/tmp). So is a path
through a share of this computer, or an administrative share
(\\\\localhost\\C$), and on macOS and Linux a folder on such a share
mounted (/Volumes/C$): clean it by its local path. So is the root of an
installation of Windows anywhere (a folder holding Windows\\System32: a
mounted Windows drive, /mnt/c), with its Windows, Program Files and
ProgramData folders; its Users folder stays cleanable. A folder with the
identity of one of these, or such a root, is never entered.

Each file is examined through its folder, never following a link, and judged
again as it is removed, and nothing is removed in a folder that has left the
tree. A file that cannot be removed, or a folder that cannot be entered or
that moves while it is cleaned, is reported, and the cleaning carries on
everywhere else; remove-empty-dir, by contrast, stops at its first
unforeseen failure.";

/// What `--help` prints after the options, before the version and licence.
const EXIT_STATUS: &str = "\
Exit status:
  0  cleaned, with no failure; with --dry-run, it would be
  1  not cleaned: PATH is, or lies inside, a folder listed as not safe;
     nothing was removed
  2  PATH does not exist, is not a directory, is the root of the system, is
     or lies inside a folder of the system, or cannot be read, or a usage
     error; nothing was removed
  3  the cleaning met failures and carried on: each is printed, and only
     junk was removed; with --dry-run, failures are foreseen
  130, 143, 129  it was interrupted (SIGINT or Ctrl+C, SIGTERM, SIGHUP:
     128 and the signal's number), and stopped between two removals,
     having printed each file it removed and their count

Each file removed, as it is removed, and then their count, go to standard
output (a cleaning interrupted part-way has shown what it removed); failures,
refusals and errors to standard error. In every path printed, control
characters, line and paragraph separators, bidirectional controls and
whatever is not valid text are escaped (\\n, \\r, \\t, \\xHH, \\u{...}), and
a backslash that would begin an escape is doubled, so that no name can break
a line, reorder it, or drive the terminal. If the result cannot be written
(a closed pipe, a full disk), that is said on standard error, with the
result, and the exit status is still that of the cleaning.";

// The help of the options. clap is built without its wrap_help feature, so
// it prints these as they are: the short ones fit beside the option names
// in 80 columns, and the lines of the long ones fit in 80 columns after
// clap's indentation of ten spaces.

/// What `-h` says of `--recursive`.
const RECURSIVE_HELP: &str = "Clean the whole tree below PATH, not only its own files";

/// What `--help` says of `--recursive`.
const RECURSIVE_LONG_HELP: &str = "\
Descend into subfolders, and clean the whole tree below PATH.

Without it only the entries directly in PATH are judged, and no
folder is entered, junk folders (__pycache__) included.";

/// What `-h` says of `--dry-run`.
const DRY_RUN_HELP: &str = "Check only: report what would be removed, and remove nothing";

/// What `--help` says of `--dry-run`.
const DRY_RUN_LONG_HELP: &str = "\
Check only: report what would be removed, and remove nothing.

The check walks the tree as the cleaning does, reading what it would
read, and also reports the failures that can be foreseen
(permissions, in the system's words, flags, sticky folders and, on
macOS, access control lists).";

/// What `-h` says of `--unsafe`.
const UNSAFE_HELP: &str = "Count overridable unsafe files (*.bak, NAME.EXT~) as junk";

/// What `--help` says of `--unsafe`.
const UNSAFE_LONG_HELP: &str = "\
Also count as junk a file whose name only overridable unsafe rules
match: a temporary or backup copy (*.bak, NAME.EXT~), whose loss is
that of the copy alone, and a .tmp file older than 2 days. A name
that any unsafe rule that is not overridable also matches still
stays (.notes.txt.un~, the undo history of Vim), and no unsafe
folder (.Trashes, snapshots, version stores) is entered because of
it. On Windows, while the list of files to rename or delete at the
next restart cannot be read, the option is suspended: the files that
it alone would remove stay, and clean-dir says so.";

/// The arguments of `clean-dir`. The help texts are the constants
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
    /// The directory to clean.
    path: PathBuf,

    /// Descend into subfolders (see [`RECURSIVE_HELP`] and
    /// [`RECURSIVE_LONG_HELP`]).
    #[arg(short, long, help = RECURSIVE_HELP, long_help = RECURSIVE_LONG_HELP)]
    recursive: bool,

    /// Check only, and remove nothing (see [`DRY_RUN_HELP`] and
    /// [`DRY_RUN_LONG_HELP`]).
    #[arg(short = 'n', long, help = DRY_RUN_HELP, long_help = DRY_RUN_LONG_HELP)]
    dry_run: bool,

    /// Count overridable unsafe files as junk (see [`UNSAFE_HELP`] and
    /// [`UNSAFE_LONG_HELP`]). `unsafe` is a reserved word of Rust, hence the
    /// name of the field.
    #[arg(long = "unsafe", help = UNSAFE_HELP, long_help = UNSAFE_LONG_HELP)]
    allow_unsafe: bool,

    /// Print the version, licence and warranty disclaimer, and exit.
    #[arg(short = 'v', long = "version", action = ArgAction::Version)]
    version: Option<bool>,
}

/// Cleans (or checks) the directory given, reports the outcome, and exits
/// with the status of the cleaning.
fn main() -> ExitCode {
    // clap handles -h, -v and usage errors (status 2) itself.
    let arguments = Arguments::parse();
    // Counts are printed with the grouping of the locale, in its codeset.
    let grouping = Grouping::from_environment();
    let options = Options::new()
        .recursive(arguments.recursive)
        .allow_unsafe(arguments.allow_unsafe);
    let (verb, failed) = if arguments.dry_run {
        ("would remove", "would fail")
    } else {
        ("removed", "failed")
    };
    // Ctrl+C, SIGTERM and SIGHUP set a flag rather than end the process:
    // the cleaning stops between two removals, and what it removed, and
    // their count, are printed before the program exits with the status of
    // the signal.
    let interruption = cli::Interruption::watch();
    let stop = || interruption.stop();
    // Each file is printed as it is removed (or found removable), so that a
    // cleaning interrupted part-way has shown what it removed; the count
    // follows at the end.
    let result = cli::clean_reporting(
        &arguments.path,
        &options,
        !arguments.dry_run,
        &mut |path| {
            cli::print_answer(PROGRAM, &cli::removal(path, verb));
        },
        &stop,
    );
    let status = report(result, verb, failed, grouping);
    ExitCode::from(cli::finish(PROGRAM, status, &interruption))
}

/// Reports the result of the cleaning, `verb` and `failed` being the words
/// of a removal and of a failure, the counts grouped with `grouping`, and
/// returns its exit status.
fn report(
    result: jetsam::Result<jetsam::CleanOutcome>,
    verb: &str,
    failed: &str,
    grouping: Grouping,
) -> u8 {
    match result {
        Ok(cleaned) => {
            // The cleaning has happened: if the result cannot be printed, it
            // is reported on standard error instead, and the status stays 0.
            cli::print_answer(PROGRAM, &cli::cleaning_count(&cleaned, verb, grouping));
            cli::report_suspension(PROGRAM, cleaned.unsafe_suspended);
            exit::POSITIVE
        }
        Err(JetsamError::IncompleteClean {
            cleaned, failures, ..
        }) => {
            // What was removed has been printed as it went, and then its
            // count, and every failure, after the count of them.
            cli::print_answer(PROGRAM, &cli::cleaning_count(&cleaned, verb, grouping));
            cli::report_suspension(PROGRAM, cleaned.unsafe_suspended);
            cli::print_message(
                PROGRAM,
                &format!(
                    "incomplete: {}",
                    cli::count(failures.len(), "failure", "failures", grouping)
                ),
            );
            for failure in &failures {
                cli::print_message(
                    PROGRAM,
                    &format!("{failed}: {}", cli::render_error(failure, grouping)),
                );
            }
            exit::INCOMPLETE
        }
        Err(error) => {
            // A refused target is reported as "not cleaned" (status 1);
            // anything else as an error (2). Nothing was removed.
            let status = cli::exit_code(&error);
            let label = if status == exit::NEGATIVE {
                "not cleaned"
            } else {
                "error"
            };
            cli::print_message(
                PROGRAM,
                &format!("{label}: {}", cli::render_error(&error, grouping)),
            );
            status
        }
    }
}
