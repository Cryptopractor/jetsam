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

//! `remove-empty-dir [-r] [-n] [--unsafe] PATH`: removes the directory if
//! it holds nothing but junk (with `--unsafe`, overridable unsafe files
//! count as junk). Exits with 0 when it was removed (or, with
//! `--dry-run`, would be), 1 when it holds something that is not junk
//! (nothing is removed), 2 on any other error (nothing is removed), and 3
//! when a removal began and stopped part-way (only junk was removed).
//!
//! Every path printed, in a refusal or an error on standard error, is
//! escaped by `cli::escape_path`: a control character in a name, a line or
//! paragraph separator, a bidirectional control, or whatever in it is not
//! valid text, never reaches the terminal as it is, so that no name can
//! forge a line of a message, reorder it, or drive the terminal. SIGINT
//! (Ctrl+C), SIGTERM and SIGHUP stop the removal between two entries
//! (`cli::Interruption`): the program says what it removed, and exits with
//! 128 and the signal's number.
//!
//! The exit status is that of the removal: if the result cannot be written
//! to standard output (a closed pipe, a full disk), that is reported on
//! standard error, with the result, and the status does not change, since
//! the removal has already happened.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, Parser};
use jetsam::Options;
use jetsam::cli::{self, Grouping, exit};

/// The name of the program, which every message of its own on standard
/// error begins with (a usage error, which clap reports, begins with
/// `error:` instead).
const PROGRAM: &str = "remove-empty-dir";

/// What `-h` prints above the usage.
const ABOUT: &str = "\
Remove a directory, or with -r a whole tree, if it holds nothing but junk.
Nothing that is not junk is ever removed; --help says what counts as junk.";

/// What `--help` prints above the usage: what is removed, in full, since
/// this program deletes files.
const LONG_ABOUT: &str = "\
Remove the directory PATH if it holds nothing but junk or, with --recursive,
the whole tree below it if every directory in it holds nothing but junk.
Nothing that is not junk is ever removed.

Junk is decided by name, from the canonical data of jetsam; the contents of
a file are read in one case alone, a ._NAME off macOS (below). These are
junk:

  - A regular file whose exact name is listed as safe to delete (Thumbs.db,
    desktop.ini), or whose name matches a safe pattern or a safe extension
    (*.temp, *.crdownload) and nothing that is listed as not safe. Many
    names are listed as not safe and are never junk, *.bak, *.log and
    *.lock among them, since they can hold the only copy of something.
  - A .tmp file older than 30 days (2 days with --unsafe). A younger one
    may be the working file of a running program, a library that an
    installer staged, or after a crash the only copy of a document. Its
    age is the time since it was last modified (a copy keeps that time);
    the time it was last read does not count. On Windows a file on the
    system's list of files to rename or delete at the next restart is
    never junk, whatever its name or age.
  - A companion, ._NAME, which macOS writes beside NAME to hold its extended
    attributes and resource fork, and a describer, .DS_Store, which holds
    metadata about the other entries of its folder. On macOS both are
    removed with their folder, which goes only if everything else in it
    goes too. On every other platform, where only a Mac would read them, a
    .DS_Store is plain junk, and a ._NAME goes with its NAME, or alone if
    it holds no resource fork with content (none, an empty one, or the
    blank one that macOS writes) and nothing has touched it for more than
    ten minutes, since Samba writes a fork after the header.
  - A junk folder (__pycache__, .mypy_cache) or a describer folder
    (.AppleDouble, @eaDir) met inside the tree. Such a folder is
    removed whole, with everything in it whatever the names, a folder
    named like an unsafe one included, with or without --recursive: only
    a symbolic link, a special file or a mount point inside it stops the
    removal. Named as PATH itself, such a folder is judged entry by entry
    like any other.
  - With --unsafe, a file whose name only overridable unsafe rules match:
    a temporary or backup copy (*.bak, NAME.EXT~), whose loss is that of
    the copy alone. A name that any other unsafe rule also matches still
    stops the removal, and so does every unsafe folder but one inside a
    junk folder, which goes with it, with or without --unsafe.

Anything else stops the removal, and then nothing is removed: a file that is
not junk; without --recursive, any other subdirectory, even an empty one; a
folder listed as not safe (.Trashes, .Spotlight-V100, the Linux Trash of any
user, .Trash-1001), in any ASCII case of its name (.trashes), whether it
lies in the tree (but inside a junk folder, as above), is PATH itself or
holds PATH; a symbolic link, which is never followed; a special file; the
mount point of another file system.

PATH is refused, and nothing removed, if it is, or lies inside, a folder of
the operating system or of installed software, found by its identity
whatever the path to it: on Windows the folder of Windows, Program Files,
Program Files (x86), Program Files (Arm) and ProgramData; on macOS /System,
/Library, /usr, /bin, /sbin, /private (but for the users' temporary folders
/private/tmp, /private/var/tmp and /private/var/folders), /Applications,
/opt and /pkg; on Linux /usr, /bin, /sbin, /lib, /lib32, /lib64, /libx32,
/etc, /boot, /opt, /var, /proc, /sys, /dev and /run (but for /run/media,
/run/user, /var/home, /var/mnt and /var/tmp). So is a path through a share
of this computer, or an administrative share (\\\\localhost\\C$), and on
macOS and Linux a folder on such a share mounted (/Volumes/C$): remove it
by its local path. So is the root of an installation of Windows anywhere (a
folder holding Windows\\System32: a mounted Windows drive, /mnt/c), with
its Windows, Program Files and ProgramData folders. A tree that holds such
a folder is not removed either.

The whole tree is checked before anything is removed, and each entry is
checked again as it is removed, so a tree that does not change is removed
all or nothing. Refusals that can be foreseen (permissions, flags, sticky
directories and, on macOS, access control lists) are found by the check.
Junk that appears during the removal is removed too; anything else that
appears stops it, perhaps part-way, and still only junk has been removed.";

/// What `--help` prints after the options, before the version and licence.
const EXIT_STATUS: &str = "\
Exit status:
  0  removed; with --dry-run, it would be removed
  1  not removed: the tree holds something that is not junk; nothing was
     removed
  2  PATH does not exist, is not a directory, or is or lies inside a folder
     of the system, a permission or I/O error, or a usage error; nothing
     was removed
  3  the removal began and stopped part-way; only junk was removed
  130, 143, 129  it was interrupted (SIGINT or Ctrl+C, SIGTERM, SIGHUP:
     128 and the signal's number), and stopped between two removals,
     having printed what it removed; only junk was removed

The result goes to standard output, refusals and errors to standard error.
In every path printed, control characters, line and paragraph separators,
bidirectional controls and whatever is not valid text are escaped (\\n,
\\r, \\t, \\xHH, \\u{...}), and a backslash that would begin an escape is
doubled, so that no name can break a line, reorder it, or drive the
terminal.
If the result cannot be written (a closed pipe, a full disk), that is said
on standard error, with the result, and the exit status is still that of
the removal.";

// The help of the options. clap is built without its wrap_help feature, so
// it prints these as they are: the short ones fit beside the option names
// in 80 columns, and the lines of the long ones fit in 80 columns after
// clap's indentation of ten spaces.

/// What `-h` says of `--recursive`.
const RECURSIVE_HELP: &str = "Remove the whole tree if all its directories hold only junk";

/// What `--help` says of `--recursive`.
const RECURSIVE_LONG_HELP: &str = "\
Descend into subdirectories: remove the whole tree if every
directory in it holds nothing but junk.

Without it, any subdirectory other than a junk or a describer folder
(__pycache__, .AppleDouble, @eaDir) stops the removal, even an empty
one; those folders are removed whole either way.";

/// What `-h` says of `--dry-run`.
const DRY_RUN_HELP: &str = "Check only: report what would be removed, and remove nothing";

/// What `--help` says of `--dry-run`.
const DRY_RUN_LONG_HELP: &str = "\
Check only: report what would be removed, and remove nothing.

The check is the first phase of the removal itself, so it gives the
answer and the exit status that the removal would give, unless the
tree changes in between or the system refuses something that could
not be foreseen.";

/// What `-h` says of `--unsafe`.
const UNSAFE_HELP: &str = "Count overridable unsafe files (*.bak, NAME.EXT~) as junk";

/// What `--help` says of `--unsafe`.
const UNSAFE_LONG_HELP: &str = "\
Also count as junk a file whose name only overridable unsafe rules
match: a temporary or backup copy (*.bak, NAME.EXT~), whose loss is
that of the copy alone, and a .tmp file older than 2 days. A name
that any unsafe rule that is not overridable also matches still
stops the removal (.notes.txt.un~, the undo history of Vim), and so
does every unsafe folder (.Trashes, snapshots, version stores),
whatever this option says, but one inside a junk folder, which goes
with it. On Windows, while the list of files to
rename or delete at the next restart cannot be read, the option is
suspended, and a file that it alone would let go stops the removal,
which says so.";

/// The arguments of `remove-empty-dir`. The help texts are the constants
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
    /// The directory to remove.
    path: PathBuf,

    /// Descend into subdirectories (see [`RECURSIVE_HELP`] and
    /// [`RECURSIVE_LONG_HELP`]: without it, any subdirectory other than a
    /// junk folder such as `__pycache__` or a describer folder such as
    /// `.AppleDouble` stops the removal).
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

/// Removes (or checks) the directory given, reports the outcome, and exits
/// with the status of the removal.
fn main() -> ExitCode {
    // clap handles -h, -v and usage errors (status 2) itself.
    let arguments = Arguments::parse();
    // Counts are printed with the grouping of the locale, in its codeset.
    let grouping = Grouping::from_environment();
    let options = Options::new()
        .recursive(arguments.recursive)
        .allow_unsafe(arguments.allow_unsafe);
    // Ctrl+C, SIGTERM and SIGHUP set a flag rather than end the process: the
    // removal stops between two entries, and what it removed is counted
    // before the program exits with the status of the signal.
    let interruption = cli::Interruption::watch();
    let stop = || interruption.stop();
    // A dry run is exactly the removal's first phase, which changes nothing.
    let result = cli::remove_stopping(&arguments.path, &options, !arguments.dry_run, &stop);
    let status = report(result, arguments.dry_run, grouping);
    ExitCode::from(cli::finish(PROGRAM, status, &interruption))
}

/// Reports the result of the removal (of its check, with `dry_run`), the
/// counts grouped with `grouping`, and returns its exit status.
fn report(result: jetsam::Result<jetsam::RemoveOutcome>, dry_run: bool, grouping: Grouping) -> u8 {
    match result {
        Ok(removed) => {
            let verb = if dry_run { "would remove" } else { "removed" };
            // The removal has happened: if the result cannot be printed, it
            // is reported on standard error instead, and the status stays 0.
            cli::print_answer(
                PROGRAM,
                &format!("{verb} {}", cli::outcome(removed, grouping)),
            );
            exit::POSITIVE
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
            cli::print_message(
                PROGRAM,
                &format!("{label}: {}", cli::render_error(&error, grouping)),
            );
            status
        }
    }
}
