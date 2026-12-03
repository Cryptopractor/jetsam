/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * Integration tests of the command-line programs is-junk-file,
 * remove-empty-dir and clean-dir: output, exit statuses, options, help,
 * formatting, the escaping of the paths they print, and what happens when
 * the output cannot be written.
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

//! Integration tests of the command-line programs.
//!
//! Each test runs the real, built program (cargo builds it for the tests,
//! instrumented when coverage is measured) in a fresh temporary directory,
//! and checks three things a script relies on: the exit status, standard
//! output and standard error.

#![cfg(feature = "cli")]

use std::fs;
use std::io::{PipeWriter, Write as _};
use std::path::{Path, PathBuf};
use std::process::{self, Output};

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

/// Every program of the crate.
const PROGRAMS: [&str; 3] = ["is-junk-file", "remove-empty-dir", "clean-dir"];

/// The locale variables, all of which a test that sets its own locale
/// removes first, so that nothing inherited from the machine decides.
const LOCALE_VARIABLES: [&str; 4] = ["LC_ALL", "LC_NUMERIC", "LC_CTYPE", "LANG"];

/// The program `name`, run in the British English locale unless a test
/// sets another.
fn program(name: &str) -> Command {
    let mut command = Command::cargo_bin(name).expect("the program is built");
    // LC_ALL overrides every other locale variable, so the expected counts
    // ("1,234 files") do not depend on the machine the tests run on.
    command.env("LC_ALL", "en_GB.UTF-8");
    command
}

/// The program `name` as a plain [`process::Command`], in the British
/// English locale, for the tests that choose its standard streams
/// themselves: `assert_cmd` always connects them to pipes of its own.
fn plain(name: &str) -> process::Command {
    let mut command = process::Command::new(assert_cmd::cargo::cargo_bin(name));
    command.env("LC_ALL", "en_GB.UTF-8");
    command
}

/// The writing end of a pipe whose reading end is already closed: writing
/// to it fails with a broken pipe (`EPIPE`), as writing to a pipeline does
/// once its reader (`head`, a logger) has exited.
///
/// A program that another test spawns at the very instant the pipe is made
/// may inherit its reading end (on macOS a pipe is made, and only then
/// marked to be closed on exec, in two steps) and hold it open while it
/// runs, and a program given that pipe could then write to it without
/// failing (it did once, under the full suite). One byte written tells:
/// a pipe that takes it is let go and another is made, and once one fails
/// with a broken pipe no reader can appear again, its last one closed.
fn broken_pipe() -> PipeWriter {
    for _ in 0..100 {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        drop(reader);
        if writer
            .write_all(b"x")
            .is_err_and(|error| error.kind() == std::io::ErrorKind::BrokenPipe)
        {
            return writer;
        }
    }
    panic!("no pipe could be made whose reading end was closed everywhere");
}

/// Standard error of a finished program, as text.
fn errors_of(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("UTF-8 on standard error")
}

/// `path` as the programs print it, escaped by `jetsam::cli::escape_path`.
///
/// The temporary paths of these tests are printed unchanged on Unix; on
/// Windows a backslash that stands before `n`, `r`, `t`, `x` or `u` is
/// doubled (`...\.tmpAbC\t\a.temp` is printed `...\.tmpAbC\\t\a.temp`). The
/// escaping itself is tested exactly by the unit tests of the module, and
/// here, on Unix, against names written out by hand.
fn printed(path: &Path) -> String {
    jetsam::cli::escape_path(path)
}

/// A temporary directory with an empty directory `t` inside.
fn fresh() -> (TempDir, PathBuf) {
    let guard = tempfile::tempdir().expect("a temporary directory");
    // The tree lives one level down, so removing it leaves the temporary
    // directory itself for the guard to clean up.
    let root = guard.path().join("t");
    fs::create_dir(&root).expect("create t");
    (guard, root)
}

/// Brief: a junk file prints true and exits with 0.
#[test]
fn junk_file_is_true() {
    let (_guard, root) = fresh();
    let file = root.join("a.temp");
    fs::write(&file, b"").expect("create a file");
    // "true" on standard output and status 0: the two signals a script
    // can test, by reading the output or by `if is-junk-file ...`.
    program("is-junk-file")
        .arg(&file)
        .assert()
        .code(0)
        .stdout("true\n");
}

/// Brief: a file that is not junk prints false and exits with 1.
#[test]
fn other_file_is_false() {
    let (_guard, root) = fresh();
    let file = root.join("main.py");
    fs::write(&file, b"").expect("create a file");
    // A definite "no" is status 1 with "false", distinct from errors (2).
    program("is-junk-file")
        .arg(&file)
        .assert()
        .code(1)
        .stdout("false\n");
}

/// A recent .tmp file is not junk: after a crash it can be the only copy of a
/// document, so the extension is listed as not safe until it is old.
#[test]
fn tmp_files_are_not_junk() {
    let (_guard, root) = fresh();
    let file = root.join("~WRD0001.tmp");
    fs::write(&file, b"").expect("create a file");
    program("is-junk-file")
        .arg("--explain")
        .arg(&file)
        .assert()
        .code(1)
        .stdout(predicate::str::starts_with(
            "false\nextension \"tmp\", temp, not safe to delete until it is older than 30 days (2 days with --unsafe): ",
        ));
}

/// Brief: a missing path is an error with status 2.
#[test]
fn missing_file_is_an_error() {
    let (_guard, root) = fresh();
    program("is-junk-file")
        // Nothing on standard output: a missing path has no verdict.
        .arg(root.join("absent.temp"))
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicate::str::starts_with(
            "is-junk-file: error: path does not exist: ",
        ));
}

/// Brief: a directory is an error with status 2.
#[test]
fn directory_is_an_error() {
    let (_guard, root) = fresh();
    // A directory is a usage mistake for is-junk-file, so an error, not "false".
    program("is-junk-file").arg(&root).assert().code(2).stderr(
        predicate::str::contains("not a regular file")
            .and(predicate::str::contains("is a directory")),
    );
}

/// --explain names the rule, its category, what the verdict means and the
/// rule's note.
#[test]
fn explain_names_the_rule() {
    let (_guard, root) = fresh();
    // One file of each verdict: safe by extension, unsafe by extension, a
    // describer that is kept, and unlisted. Each prints the verdict, then
    // one line of explanation.
    for (name, status, second_line) in [
        ("a.temp", 0, "extension \"temp\", temp, safe to delete: "),
        (
            "Cargo.lock",
            1,
            "extension \"lock\", lock, not safe to delete: ",
        ),
        // A describer: the folder already holds Cargo.lock, which is not
        // junk, so the .DS_Store that may describe it is kept on macOS; on
        // every other platform it is plain junk.
        #[cfg(target_os = "macos")]
        (
            ".DS_Store",
            1,
            "file name \".DS_Store\", os-metadata, kept until everything else in its folder is gone or is junk: ",
        ),
        #[cfg(not(target_os = "macos"))]
        (
            ".DS_Store",
            0,
            "file name \".DS_Store\", os-metadata, safe to delete here, since only macOS reads it, and it is kept there while it may be needed: ",
        ),
        ("notes.txt", 1, "no rule matches this name"),
    ] {
        let file = root.join(name);
        fs::write(&file, b"").expect("create a file");
        let output = program("is-junk-file")
            .arg("--explain")
            .arg(&file)
            .output()
            .expect("run");
        assert_eq!(output.status.code(), Some(status), "{name}");
        let text = String::from_utf8(output.stdout).expect("UTF-8 output");
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{name}: {text}");
        assert!(lines[1].starts_with(second_line), "{name}: {}", lines[1]);
    }
}

/// A describer alone in its folder describes nothing any more: it is junk.
#[test]
fn explain_resolves_describers() {
    let (_guard, root) = fresh();
    let describer = root.join(".DS_Store");
    fs::write(&describer, b"").expect("create a file");
    // A junk neighbour does not keep it either.
    fs::write(root.join("Thumbs.db"), b"").expect("create a file");
    program("is-junk-file")
        .arg("--explain")
        .arg(&describer)
        .assert()
        .code(0)
        .stdout(predicate::str::starts_with(if cfg!(target_os = "macos") {
            "true\nfile name \".DS_Store\", os-metadata, safe to delete: "
        } else {
            "true\nfile name \".DS_Store\", os-metadata, safe to delete here, since only macOS reads it, and it is kept there while it may be needed: "
        }));
}

/// --explain on a companion says whether the file it accompanies keeps it.
#[test]
fn explain_resolves_companions() {
    let (_guard, root) = fresh();
    // First the companion alone: its file is gone, so it is junk.
    let companion = root.join("._photo.jpg");
    fs::write(&companion, b"").expect("create a file");
    program("is-junk-file")
        .arg("--explain")
        .arg(&companion)
        .assert()
        .code(0)
        .stdout(predicate::str::starts_with(if cfg!(target_os = "macos") {
            "true\npattern \"._*\", os-metadata, safe to delete: "
        } else {
            "true\npattern \"._*\", os-metadata, safe to delete here: what it accompanies is gone or is junk, or it holds no resource fork with content, and only macOS reads the rest: "
        }));
    // Then with photo.jpg beside it: the companion now holds the metadata
    // of a file that is kept, so it is kept too, on macOS; on every other
    // platform it is plain junk.
    fs::write(root.join("photo.jpg"), b"").expect("create a file");
    #[cfg(target_os = "macos")]
    program("is-junk-file")
        .arg("--explain")
        .arg(&companion)
        .assert()
        .code(1)
        .stdout(predicate::str::starts_with(
            "false\npattern \"._*\", os-metadata, kept until the file it accompanies is gone or is junk: ",
        ));
    // Elsewhere it is read (decision 14): an empty file is no AppleDouble
    // file read with certainty, so it is kept there too.
    #[cfg(not(target_os = "macos"))]
    program("is-junk-file")
        .arg("--explain")
        .arg(&companion)
        .assert()
        .code(1)
        .stdout(predicate::str::starts_with(
            "false\npattern \"._*\", os-metadata, kept until the file it accompanies is gone or is junk: ",
        ));
}

/// -v and --version print the version, the licence and the disclaimer.
#[test]
fn version_prints_the_licence() {
    // Every program, both spellings: the version line, then the licence
    // and the warranty disclaimer, as every program of the project prints.
    for name in PROGRAMS {
        for flag in ["-v", "--version"] {
            program(name).arg(flag).assert().code(0).stdout(
                predicate::str::starts_with(format!("{name} {}", env!("CARGO_PKG_VERSION")))
                    .and(predicate::str::contains("GNU GPL version 3 or later"))
                    .and(predicate::str::contains("There is NO WARRANTY")),
            );
        }
    }
}

/// -h and --help print the usage, the version and the licence.
#[test]
fn help_prints_usage_and_licence() {
    // The help names -v for the version (not clap's default -V) and ends
    // with the licence.
    for name in PROGRAMS {
        for flag in ["-h", "--help"] {
            program(name).arg(flag).assert().code(0).stdout(
                predicate::str::contains("Usage:")
                    .and(predicate::str::contains("-v, --version"))
                    .and(predicate::str::contains("Licence GPLv3+")),
            );
        }
    }
}

/// --help says in full what remove-empty-dir removes: junk and describer
/// folders whole, companions and describers with their folder, and that a
/// .tmp file is not junk; -h stays short and points to it.
#[test]
fn help_of_remove_empty_dir_says_what_is_removed() {
    program("remove-empty-dir")
        .arg("--help")
        .assert()
        .code(0)
        .stdout(
            predicate::str::contains(
                "A junk folder (__pycache__, .mypy_cache) or a describer folder",
            )
            .and(predicate::str::contains(
                "removed whole, with everything in it",
            ))
            .and(predicate::str::contains("A companion, ._NAME"))
            .and(predicate::str::contains("a describer, .DS_Store"))
            .and(predicate::str::contains("A .tmp file"))
            .and(predicate::str::contains("Named as PATH itself"))
            .and(predicate::str::contains(".Trashes"))
            .and(predicate::str::contains("Exit status:"))
            .and(predicate::str::contains(
                "3  the removal began and stopped part-way",
            ))
            .and(predicate::str::contains("a closed pipe, a full disk")),
        );
    program("remove-empty-dir")
        .arg("-h")
        .assert()
        .code(0)
        .stdout(
            predicate::str::contains("--help says what counts as junk")
                .and(predicate::str::contains("Exit status:").not()),
        );
}

/// --help says in full what is-junk-file calls junk: the order in which
/// rules decide, companions, describers, and that a .tmp file is not junk.
#[test]
fn help_of_is_junk_file_says_what_is_junk() {
    program("is-junk-file")
        .arg("--help")
        .assert()
        .code(0)
        .stdout(
            predicate::str::contains("A name listed exactly decides alone")
                .and(predicate::str::contains("listed as not safe"))
                .and(predicate::str::contains("A .tmp file"))
                .and(predicate::str::contains("A companion, ._NAME"))
                .and(predicate::str::contains("A describer, .DS_Store"))
                .and(predicate::str::contains("never followed"))
                .and(predicate::str::contains("Exit status:")),
        );
    program("is-junk-file")
        .arg("-h")
        .assert()
        .code(0)
        .stdout(predicate::str::contains(
            "--help says exactly what counts as junk",
        ));
}

/// No line of any help is wider than 80 columns, but the standard licence
/// line, which is GNU's.
#[test]
fn help_fits_in_eighty_columns() {
    for name in PROGRAMS {
        for flag in ["-h", "--help"] {
            let output = program(name).arg(flag).output().expect("run");
            let text = String::from_utf8(output.stdout).expect("UTF-8 output");
            for line in text.lines() {
                assert!(
                    line.chars().count() <= 80 || line.starts_with("Licence GPLv3+"),
                    "{name} {flag}: {line}"
                );
            }
        }
    }
}

/// A usage error exits with 2.
#[test]
fn usage_errors_exit_with_two() {
    // No path at all, and an unknown option: clap reports both, status 2.
    program("is-junk-file").assert().code(2);
    program("remove-empty-dir")
        .arg("--bogus")
        .arg("x")
        .assert()
        .code(2);
}

/// Brief: an empty directory is removed with status 0.
#[test]
fn empty_directory_is_removed() {
    let (_guard, root) = fresh();
    // The singular "directory" and the plural "files" (zero is plural).
    program("remove-empty-dir")
        .arg(&root)
        .assert()
        .code(0)
        .stdout("removed 1 directory, 0 files\n");
    assert!(!root.exists());
}

/// Brief: a directory with a file that is not junk exits with 1 and names
/// the entry; nothing is removed.
#[test]
fn non_junk_is_refused() {
    let (_guard, root) = fresh();
    fs::write(root.join("a.temp"), b"").expect("create a file");
    // One junk file and one that is not: the refusal must name keep.txt
    // and leave a.temp where it was.
    fs::write(root.join("keep.txt"), b"").expect("create a file");
    program("remove-empty-dir")
        .arg(&root)
        .assert()
        .code(1)
        .stdout("")
        .stderr(
            predicate::str::starts_with("remove-empty-dir: not removed: found non-junk entry")
                .and(predicate::str::contains("keep.txt")),
        );
    // Nothing was removed, not even the junk.
    assert!(root.join("a.temp").exists());
}

/// A junk folder met inside the tree goes whole, whatever its files are
/// called, without --recursive, as the help says.
#[test]
fn junk_folders_go_whole() {
    let (_guard, root) = fresh();
    let thumbnails = root.join("@eaDir").join("deep");
    fs::create_dir_all(&thumbnails).expect("create the folders");
    fs::write(thumbnails.join("holiday.jpg"), b"").expect("create a file");
    program("remove-empty-dir")
        .arg(&root)
        .assert()
        .code(0)
        .stdout("removed 3 directories, 1 file\n");
    assert!(!root.exists());
}

/// A folder listed as not safe is refused as the target, and so is a
/// folder inside one; nothing is removed, and the reason is given.
#[test]
fn unsafe_folders_are_refused_around_the_target() {
    let (_guard, root) = fresh();
    let trashes = root.join(".Trashes");
    let inside = trashes.join("501");
    fs::create_dir_all(&inside).expect("create the folders");
    program("remove-empty-dir")
        .arg(&trashes)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "directory name \".Trashes\" lists it as os-metadata, but not as safe to delete: ",
        ));
    program("remove-empty-dir")
        .arg(&inside)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "it lies inside a directory listed as not safe to delete (directory name \".Trashes\"): ",
        ));
    assert!(inside.exists());
}

/// A folder listed as unsafe, met in a walk under another spelling of its
/// name or matched by a directory pattern, refuses the removal with status
/// 1, in these exact words, and nothing is removed: the reproduction of the
/// report of 2nd December 2026, in which `remove-empty-dir -r base`, with
/// `base/.trash` holding only a `.DS_Store`, removed both (status 0,
/// "removed 2 directories, 1 file").
#[test]
fn unsafe_folders_in_another_spelling_are_refused_in_a_walk() {
    let (_guard, root) = fresh();
    let base = root.join("base");
    let trash = base.join(".trash");
    fs::create_dir_all(&trash).expect("create base/.trash");
    fs::write(trash.join(".DS_Store"), b"").expect("create a describer");
    program("remove-empty-dir")
        .arg("-r")
        .arg(&base)
        .assert()
        .code(1)
        .stdout("")
        .stderr(format!(
            "remove-empty-dir: not removed: found non-junk entry '{}': directory name \".Trash\" lists it as os-metadata, but not as safe to delete: Trash folder of macOS (~/.Trash) and of Linux desktops at a volume root; it holds trashed files.\n",
            printed(&trash)
        ));
    assert!(trash.join(".DS_Store").exists(), "nothing may be removed");
    // The per-user trash of another user of a Linux desktop, by its pattern.
    fs::remove_dir_all(&trash).expect("clear the folder of the first case");
    let per_user = base.join(".Trash-1001");
    fs::create_dir_all(per_user.join("files")).expect("create base/.Trash-1001/files");
    program("remove-empty-dir")
        .arg("--dry-run")
        .arg(&base)
        .assert()
        .code(1)
        .stdout("")
        .stderr(format!(
            "remove-empty-dir: not removed: found non-junk entry '{}': directory pattern \".Trash-*\" lists it as os-metadata, but not as safe to delete: Per-user Trash of Linux desktops on a removable or secondary volume, named .Trash-<user number> ($topdir/.Trash-$uid); it holds trashed files that may still be restored.\n",
            printed(&per_user)
        ));
    assert!(per_user.join("files").exists(), "nothing may be removed");
}

/// A missing directory and a file are errors with status 2.
#[test]
fn bad_targets_exit_with_two() {
    let (_guard, root) = fresh();
    program("remove-empty-dir")
        // A path that does not exist, then a file: neither can be removed as a
        // directory, and both are errors (2) rather than refusals (1).
        .arg(root.join("absent"))
        .assert()
        .code(2)
        .stderr(predicate::str::contains("path does not exist"));
    let file = root.join("a.temp");
    fs::write(&file, b"").expect("create a file");
    program("remove-empty-dir")
        .arg(&file)
        .assert()
        .code(2)
        .stderr(predicate::str::contains("not a directory"));
}

/// A folder of the operating system or of installed software, and a folder
/// inside one, are refused by both programs with exit status 2, in words
/// that name the folder (the owner's decision S2 of 2nd December 2026); the
/// dry runs alone are run, and refused before anything is examined.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn folders_of_the_system_are_refused() {
    // The words that name `folder` as the folder of the system found.
    let words = |folder: &str| {
        format!(
            "it is a folder of the operating system or of installed software ({folder}), \
             or lies inside one; clean or remove a folder of your own instead"
        )
    };
    for name in ["remove-empty-dir", "clean-dir"] {
        for target in ["/usr", "/usr/bin", "/usr/"] {
            let output = program(name)
                .args(["--dry-run", "--recursive", target])
                .assert()
                .code(2)
                .get_output()
                .stderr
                .clone();
            let stderr = String::from_utf8_lossy(&output);
            // On a merged /usr (Debian, Ubuntu, Fedora) /bin is /usr/bin, so
            // the refusal of /usr/bin may name /bin, the first listed folder
            // that it is by its identity; /usr itself is named only as /usr.
            assert!(
                stderr.contains(&words("/usr"))
                    || (target == "/usr/bin" && stderr.contains(&words("/bin"))),
                "{name} {target}: {stderr}"
            );
        }
    }
}

/// A symbolic link given as the target of a removal, with a trailing
/// separator or `/.` too, is refused as a link (status 2), in the dry run
/// and the removal, and nothing is removed: a removal never follows a link
/// to the directory it leads to (the owner's decision of 2nd December 2026,
/// fail safe: as POSIX resolves `link/`, the removal would take that
/// directory and leave the link dangling). clean-dir, which removes no
/// folder, cleans that directory through `link/`, and the link stays.
#[cfg(unix)]
#[test]
fn links_are_refused_as_targets_of_a_removal_whatever_follows_them() {
    let (_guard, root) = fresh();
    let real = root.join("real");
    fs::create_dir(&real).expect("create a directory");
    fs::write(real.join("a.temp"), b"").expect("create a file");
    let link = root.join("link");
    std::os::unix::fs::symlink(&real, &link).expect("create a link");
    for given in ["link", "link/", "link/."] {
        for flags in [&["--dry-run"][..], &[]] {
            program("remove-empty-dir")
                .args(flags)
                .arg(root.join(given))
                .assert()
                .code(2)
                .stderr(predicate::str::contains("is a symbolic link"));
        }
        assert!(link.is_symlink() && real.join("a.temp").exists(), "{given}");
    }
    program("clean-dir")
        .arg(root.join("link/"))
        .assert()
        .code(0);
    assert!(link.is_symlink() && real.is_dir() && !real.join("a.temp").exists());
}

/// --recursive removes a nested tree; without it the subdirectory blocks.
#[test]
fn recursion_is_optional() {
    let (_guard, root) = fresh();
    // A subdirectory holding only junk: refused without -r, removed with it.
    fs::create_dir(root.join("sub")).expect("create a directory");
    fs::write(root.join("sub").join("Thumbs.db"), b"").expect("create a file");
    program("remove-empty-dir")
        .arg(&root)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("the removal is not recursive"));
    program("remove-empty-dir")
        .arg("-r")
        .arg(&root)
        .assert()
        .code(0)
        .stdout("removed 2 directories, 1 file\n");
    assert!(!root.exists());
}

/// --dry-run reports and removes nothing.
#[test]
fn dry_run_removes_nothing() {
    let (_guard, root) = fresh();
    fs::write(root.join("a.temp"), b"").expect("create a file");
    program("remove-empty-dir")
        // The dry run reports the same counts a removal would, then the junk
        // is checked to be still there.
        .args(["--dry-run", "--recursive"])
        .arg(&root)
        .assert()
        .code(0)
        .stdout("would remove 1 directory, 1 file\n");
    assert!(root.join("a.temp").exists());
}

/// Counts are grouped as CLDR says for the locale, and the separator is
/// written in ASCII where the character-type locale is not UTF-8.
#[test]
fn counts_follow_the_locale() {
    let (_guard, root) = fresh();
    // 1,234 empty junk files: the smallest count that shows a separator,
    // and one that Spanish and Italian leave ungrouped. The tree is only
    // ever checked (-n), so it serves every locale.
    for index in 0..1_234 {
        fs::write(root.join(format!("{index}.temp")), b"").expect("create a file");
    }
    let cases: [(&[(&str, &str)], &str); 17] = [
        (&[("LC_ALL", "en_GB.UTF-8")], "1,234"),
        (&[("LC_ALL", "de_DE.UTF-8")], "1.234"),
        (&[("LC_ALL", "es_ES.UTF-8")], "1234"),
        (&[("LC_ALL", "it_IT.UTF-8")], "1234"),
        (&[("LC_ALL", "es_PE.UTF-8")], "1,234"),
        (&[("LC_ALL", "es_AR.UTF-8")], "1.234"),
        (&[("LC_ALL", "de_AT.UTF-8")], "1\u{A0}234"),
        (&[("LC_ALL", "de_CH.UTF-8")], "1'234"),
        (&[("LC_ALL", "fr_FR.UTF-8")], "1\u{202F}234"),
        (&[("LC_ALL", "fr_CA.UTF-8")], "1\u{A0}234"),
        (&[("LC_ALL", "fr_FR.ISO8859-1")], "1 234"),
        (&[("LC_ALL", "ru_RU.KOI8-R")], "1 234"),
        (&[("LANG", "fr_FR.UTF-8"), ("LC_CTYPE", "C")], "1 234"),
        (
            &[("LANG", "en_GB.UTF-8"), ("LC_NUMERIC", "de_DE.UTF-8")],
            "1.234",
        ),
        (
            &[("LC_ALL", "xx_YY.UTF-8"), ("LANG", "de_DE.UTF-8")],
            "1,234",
        ),
        (&[("LC_ALL", "C")], "1,234"),
        (&[], "1,234"),
    ];
    for (variables, count) in cases {
        let mut command = program("remove-empty-dir");
        for variable in LOCALE_VARIABLES {
            command.env_remove(variable);
        }
        for (name, value) in variables {
            command.env(name, value);
        }
        command
            .arg("-n")
            .arg(&root)
            .assert()
            .code(0)
            .stdout(format!("would remove 1 directory, {count} files\n"));
    }
}

/// An `LC_ALL` that is not valid UTF-8 is still set, and still decides: it
/// names no known locale, so the count is grouped with commas, and `LANG`
/// is not consulted.
#[cfg(unix)]
#[test]
fn invalid_locale_values_still_decide() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let (_guard, root) = fresh();
    for index in 0..1_234 {
        fs::write(root.join(format!("{index}.temp")), b"").expect("create a file");
    }
    let mut command = program("remove-empty-dir");
    for variable in LOCALE_VARIABLES {
        command.env_remove(variable);
    }
    command
        .env("LC_ALL", OsStr::from_bytes(b"\xFF"))
        .env("LANG", "de_DE.UTF-8")
        .arg("-n")
        .arg(&root)
        .assert()
        .code(0)
        .stdout("would remove 1 directory, 1,234 files\n");
}

/// A removal that has happened keeps its status when its result cannot be
/// written: no panic (status 101 before), status 0, and the result is
/// given on standard error instead, so that it is not lost.
#[test]
fn broken_output_keeps_the_status_of_a_removal() {
    let (_guard, root) = fresh();
    fs::write(root.join("a.temp"), b"").expect("create a file");
    let output = plain("remove-empty-dir")
        .arg(&root)
        .stdout(broken_pipe())
        .output()
        .expect("run");
    let errors = errors_of(&output);
    assert_eq!(output.status.code(), Some(0), "{errors}");
    assert!(!root.exists(), "the removal happened");
    assert!(
        errors.starts_with("remove-empty-dir: cannot write to standard output: "),
        "{errors}"
    );
    assert!(
        errors
            .ends_with("\nremove-empty-dir: it would have printed: removed 1 directory, 1 file\n"),
        "{errors}"
    );
    assert!(!errors.contains("panicked"), "{errors}");
}

/// The answer of is-junk-file is its status: a broken pipe changes neither
/// "true" (0) nor "false" (1), and the answer, explanation included, is
/// given on standard error.
#[test]
fn broken_output_keeps_the_answer_of_is_junk_file() {
    let (_guard, root) = fresh();
    let junk = root.join("a.temp");
    let kept = root.join("main.py");
    fs::write(&junk, b"").expect("create a file");
    fs::write(&kept, b"").expect("create a file");
    for (arguments, status, printed) in [
        (vec![junk.clone()], 0, vec!["true"]),
        (vec![kept], 1, vec!["false"]),
        (
            vec![PathBuf::from("--explain"), junk],
            0,
            vec!["true", "extension \"temp\", temp, safe to delete: "],
        ),
    ] {
        let output = plain("is-junk-file")
            .args(&arguments)
            .stdout(broken_pipe())
            .output()
            .expect("run");
        let errors = errors_of(&output);
        assert_eq!(output.status.code(), Some(status), "{errors}");
        let lines: Vec<_> = errors.lines().collect();
        assert_eq!(lines.len(), 1 + printed.len(), "{errors}");
        assert!(
            lines[0].starts_with("is-junk-file: cannot write to standard output: "),
            "{errors}"
        );
        for (line, expected) in lines[1..].iter().zip(&printed) {
            assert!(
                line.starts_with(&format!("is-junk-file: it would have printed: {expected}")),
                "{errors}"
            );
        }
    }
}

/// Messages on a broken standard error are lost, but never the status: a
/// refusal is still 1 (nothing removed), an error still 2, and a removal
/// with both streams broken is still 0.
#[test]
fn broken_error_output_keeps_the_status() {
    let (_guard, root) = fresh();
    fs::write(root.join("keep.txt"), b"").expect("create a file");
    let refused = plain("remove-empty-dir")
        .arg(&root)
        .stderr(broken_pipe())
        .output()
        .expect("run");
    assert_eq!(refused.status.code(), Some(1));
    assert!(root.join("keep.txt").exists(), "nothing removed");
    let missing = plain("is-junk-file")
        .arg(root.join("absent"))
        .stderr(broken_pipe())
        .output()
        .expect("run");
    assert_eq!(missing.status.code(), Some(2));
    fs::remove_file(root.join("keep.txt")).expect("remove the file");
    let removed = plain("remove-empty-dir")
        .arg(&root)
        .stdout(broken_pipe())
        .stderr(broken_pipe())
        .status()
        .expect("run");
    assert_eq!(removed.code(), Some(0));
    assert!(!root.exists(), "the removal happened");
}

/// A full disk (Linux's /dev/full refuses every write with ENOSPC) is
/// handled as a broken pipe is: the status of the removal stands.
#[cfg(target_os = "linux")]
#[test]
fn full_disk_keeps_the_status_of_a_removal() {
    let (_guard, root) = fresh();
    let full = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full");
    let output = plain("remove-empty-dir")
        .arg(&root)
        .stdout(full)
        .output()
        .expect("run");
    let errors = errors_of(&output);
    assert_eq!(output.status.code(), Some(0), "{errors}");
    assert!(!root.exists(), "the removal happened");
    assert!(errors.contains("No space left on device"), "{errors}");
    assert!(
        errors.ends_with("remove-empty-dir: it would have printed: removed 1 directory, 0 files\n"),
        "{errors}"
    );
}

/// An access control list that denies deletion, on an entry, on the folder
/// of an entry or on the target itself (macOS puts one on ~/Desktop), is
/// foreseen by the check: the dry run and the removal both refuse with
/// status 2, name the entry, and remove nothing.
#[cfg(target_os = "macos")]
#[test]
fn access_control_lists_are_refused_before_anything_is_removed() {
    for (denied, rule) in [
        ("b.temp", "everyone deny delete"),
        ("", "everyone deny delete_child"),
        (".", "group:everyone deny delete"),
    ] {
        let (_guard, root) = fresh();
        fs::write(root.join("a.temp"), b"").expect("create a file");
        fs::write(root.join("b.temp"), b"").expect("create a file");
        // The entry whose deletion the list denies: b.temp itself; for a
        // folder that denies deleting its entries, the first of them; for
        // the target, the target.
        let (target, named) = match denied {
            "" => (root.clone(), root.join("a.temp")),
            "." => (root.clone(), root.clone()),
            file => (root.join(file), root.join(file)),
        };
        let acl = |action: &str| {
            process::Command::new("chmod")
                .arg(action)
                .arg(rule)
                .arg(&target)
                .status()
                .expect("run chmod")
                .success()
        };
        // Both runs happen before any assertion, and the list is removed
        // again first, so that a failure cannot leave a tree that the
        // temporary directory cannot clean up.
        assert!(acl("+a"), "{rule}");
        let dry = program("remove-empty-dir")
            .arg("-n")
            .arg(&root)
            .output()
            .expect("run");
        let real = program("remove-empty-dir")
            .arg(&root)
            .output()
            .expect("run");
        assert!(acl("-a"), "{rule}");
        let expected = format!(
            "remove-empty-dir: error: I/O error on '{}': the system denies its deletion",
            printed(&named)
        );
        for output in [&dry, &real] {
            let errors = errors_of(output);
            assert_eq!(output.status.code(), Some(2), "{rule}: {errors}");
            assert!(errors.starts_with(&expected), "{rule}: {errors}");
        }
        assert!(root.join("a.temp").exists(), "{rule}: nothing removed");
        assert!(root.join("b.temp").exists(), "{rule}: nothing removed");
    }
}

/// The words of the note of the extension "bak", which the explanations
/// quote.
const BAK_NOTE: &str = "Backup copy made by AutoCAD, Chromium browsers, SQL Server, Act!, VEGAS, Terraria and many others; often the only copy of a previous version or of a whole database.";

/// The words of the note of the pattern ".#*", which refuses a name that it
/// matches even with --unsafe.
const EMACS_LOCK_NOTE: &str = "Emacs lock (usually a symbolic link) marking a file as being edited; removing it lets two sessions overwrite each other's changes.";

/// What `is-junk-file --explain` and `clean-dir` say where the unsafe option
/// they were given is suspended: on Windows, where the system's list of
/// files to rename or delete at the next restart cannot be read.
const SUSPENDED: &str = jetsam::cli::UNSAFE_SUSPENDED;

/// What a refusal of `remove-empty-dir` says of a file that the unsafe
/// option alone would let go, where the option is suspended (after the rule
/// and its category).
const SUSPENDED_REFUSAL: &str = "the unsafe option would let it go, but it is suspended: the system's list of files to rename or delete at the next restart could not be read";

/// The text of a stream of a run's output.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Whether the unsafe option given to the run of `output` was suspended, as
/// the run itself says: the programs read the machine's own list of reboot
/// operations (they are the crate as its users have it), and where Windows
/// cannot read it they suspend the option and say so, from the same
/// reading. What the list holds is the machine's, not the test's, so a test
/// of the option asserts exactly the outcome of the state that its run says
/// it met; only Windows keeps the list, so elsewhere the option is never
/// suspended (asserted).
fn said_suspended(output: &Output) -> bool {
    let said = [text(&output.stdout), text(&output.stderr)]
        .iter()
        .any(|stream| stream.contains(SUSPENDED) || stream.contains(SUSPENDED_REFUSAL));
    assert!(
        cfg!(windows) || !said,
        "only Windows keeps the list: {output:?}"
    );
    said
}

/// The status, standard output and standard error of a run.
fn outcome(output: &Output) -> (Option<i32>, String, String) {
    (
        output.status.code(),
        text(&output.stdout),
        text(&output.stderr),
    )
}

/// is-junk-file --unsafe: a backup, which only an overridable rule matches,
/// is junk with the option alone, and --explain says why in its words; a
/// name that a rule that is not overridable also matches stays not junk.
/// Where the option is suspended (see [`said_suspended`]), the backup stays
/// not junk, and --explain says why the option did not apply.
#[test]
fn unsafe_makes_overridable_files_junk() {
    let (_guard, root) = fresh();
    let backup = root.join("report.bak");
    fs::write(&backup, b"").expect("create a backup");
    program("is-junk-file")
        .arg("--explain")
        .arg(&backup)
        .assert()
        .code(1)
        .stdout(format!(
            "false\nextension \"bak\", backup, not safe to delete: {BAK_NOTE}\n"
        ));
    let output = program("is-junk-file")
        .arg("--unsafe")
        .arg("--explain")
        .arg(&backup)
        .output()
        .expect("run");
    let expected = if said_suspended(&output) {
        (
            Some(1),
            format!(
                "false\nextension \"bak\", backup, not safe to delete: {BAK_NOTE}; {SUSPENDED}\n"
            ),
        )
    } else {
        (
            Some(0),
            format!(
                "true\nextension \"bak\", backup, not safe to delete, but overridable, so --unsafe counts it as junk: {BAK_NOTE}\n"
            ),
        )
    };
    assert_eq!(outcome(&output), (expected.0, expected.1, String::new()));
    // Fail closed: an Emacs lock is not overridable, whatever else matches.
    let lock = root.join(".#report.bak");
    fs::write(&lock, b"").expect("create a lock");
    let output = program("is-junk-file")
        .arg("--unsafe")
        .arg("--explain")
        .arg(&lock)
        .output()
        .expect("run");
    let suffix = if said_suspended(&output) {
        format!("; {SUSPENDED}")
    } else {
        String::new()
    };
    assert_eq!(
        outcome(&output),
        (
            Some(1),
            format!(
                "false\npattern \".#*\", lock, not safe to delete: {EMACS_LOCK_NOTE}{suffix}\n"
            ),
            String::new()
        )
    );
    // A .tmp file stays not junk: its rule is not overridable.
    let tmp = root.join("~WRD0001.tmp");
    fs::write(&tmp, b"").expect("create a temporary file");
    program("is-junk-file")
        .arg("--unsafe")
        .arg(&tmp)
        .assert()
        .code(1)
        .stdout("false\n");
}

/// remove-empty-dir --unsafe: a folder holding backups is refused without
/// the option, in the words of the rule, and removed with it; a name that a
/// rule that is not overridable matches stops it even with the option, and
/// so does an unsafe folder. Where the option is suspended (see
/// [`said_suspended`]), the first backup stops the removal, and the refusal
/// says why the option did not apply; the other two refusals are the same
/// either way.
#[test]
fn unsafe_removes_overridable_files_and_never_folders() {
    let (_guard, root) = fresh();
    fs::write(root.join("report.bak"), b"").expect("create a backup");
    fs::write(root.join("notes.txt~"), b"").expect("create an editor's backup");
    let shown = root.join("notes.txt~");
    program("remove-empty-dir")
        .arg(&root)
        .assert()
        .code(1)
        .stdout("")
        .stderr(format!(
            "remove-empty-dir: not removed: found non-junk entry '{}': pattern \"*.*~\" lists it as backup, but not as safe to delete: Editor backup of a file's previous version (NAME~, written by Vim, Emacs, gedit and Kate); it may be the only copy of that version.\n",
            printed(&shown)
        ));
    let suspended_refusal = format!(
        "remove-empty-dir: not removed: found non-junk entry '{}': pattern \"*.*~\" lists it as backup; {SUSPENDED_REFUSAL}\n",
        printed(&shown)
    );
    for (dry_run, verb) in [(true, "would remove"), (false, "removed")] {
        let mut run = program("remove-empty-dir");
        run.arg("--unsafe");
        if dry_run {
            run.arg("--dry-run");
        }
        let output = run.arg(&root).output().expect("run");
        let suspended = said_suspended(&output);
        let expected = if suspended {
            (Some(1), String::new(), suspended_refusal.clone())
        } else {
            (
                Some(0),
                format!("{verb} 1 directory, 2 files\n"),
                String::new(),
            )
        };
        assert_eq!(outcome(&output), expected, "--dry-run {dry_run}");
        assert_eq!(root.exists(), dry_run || suspended, "--dry-run {dry_run}");
    }

    // Fail closed: the Emacs lock stops the removal, with --unsafe.
    let (_guard, root) = fresh();
    fs::write(root.join("report.bak"), b"").expect("create a backup");
    fs::write(root.join(".#report.bak"), b"").expect("create a lock");
    let shown = root.join(".#report.bak");
    program("remove-empty-dir")
        .arg("--unsafe")
        .arg(&root)
        .assert()
        .code(1)
        .stderr(format!(
            "remove-empty-dir: not removed: found non-junk entry '{}': pattern \".#*\" lists it as lock, but not as safe to delete: {EMACS_LOCK_NOTE}\n",
            printed(&shown)
        ));
    assert!(root.join("report.bak").exists(), "nothing removed");

    // Folders never: a volume's Trash stops the removal, with --unsafe.
    let (_guard, root) = fresh();
    fs::create_dir(root.join(".Trashes")).expect("create a Trash");
    program("remove-empty-dir")
        .arg("--unsafe")
        .arg("--recursive")
        .arg(&root)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "directory name \".Trashes\" lists it as os-metadata, but not as safe to delete",
        ));
    assert!(root.join(".Trashes").exists());
}

/// Both programs document --unsafe in -h and in --help, and say that it
/// never makes a folder junk, nor a name that another unsafe rule matches.
#[test]
fn help_documents_unsafe() {
    for name in PROGRAMS {
        program(name).arg("-h").assert().code(0).stdout(
            predicate::str::is_match(
                r"\n      --unsafe +Count overridable unsafe files \(\*\.bak, NAME\.EXT~\) as junk\n",
            )
            .expect("a pattern"),
        );
        program(name).arg("--help").assert().code(0).stdout(
            predicate::str::contains("Also count as junk a file whose name only overridable")
                .and(predicate::str::contains("overridable also matches")),
        );
    }
    program("remove-empty-dir")
        .arg("--help")
        .assert()
        .code(0)
        .stdout(predicate::str::contains(
            "unsafe folder (.Trashes, snapshots, version stores)",
        ));
}

/// The report of a cleaning: each path after `verb`, one to a line, and
/// then their count, as clean-dir prints it.
fn cleaning_report(verb: &str, paths: &[PathBuf]) -> String {
    let unit = if paths.len() == 1 { "file" } else { "files" };
    paths
        .iter()
        .map(|path| format!("{verb} {}\n", printed(path)))
        .chain(std::iter::once(format!("{verb} {} {unit}\n", paths.len())))
        .collect()
}

/// clean-dir removes the junk files of PATH alone, then with -r of the
/// whole tree, and never a folder; it prints each file and their count;
/// --dry-run prints the same with "would remove", and removes nothing.
#[test]
fn clean_dir_removes_junk_files_and_never_a_folder() {
    let (_guard, root) = fresh();
    for folder in ["sub", "__pycache__", "empty"] {
        fs::create_dir(root.join(folder)).expect("create a folder");
    }
    for file in ["a.temp", "keep.txt", "sub/b.temp", "__pycache__/x.pyc"] {
        fs::write(root.join(file), b"").expect("create a file");
    }
    program("clean-dir")
        .arg("--dry-run")
        .arg(&root)
        .assert()
        .code(0)
        .stdout(cleaning_report("would remove", &[root.join("a.temp")]))
        .stderr("");
    assert!(root.join("a.temp").exists(), "a dry run removes nothing");
    program("clean-dir")
        .arg(&root)
        .assert()
        .code(0)
        .stdout(cleaning_report("removed", &[root.join("a.temp")]))
        .stderr("");
    // Built with the platform's separator, as the program prints a path.
    let deeper = [
        root.join("__pycache__").join("x.pyc"),
        root.join("sub").join("b.temp"),
    ];
    program("clean-dir")
        .arg("-n")
        .arg("-r")
        .arg(&root)
        .assert()
        .code(0)
        .stdout(cleaning_report("would remove", &deeper));
    program("clean-dir")
        .arg("--recursive")
        .arg(&root)
        .assert()
        .code(0)
        .stdout(cleaning_report("removed", &deeper));
    for folder in ["sub", "__pycache__", "empty"] {
        assert!(root.join(folder).is_dir(), "{folder} is kept");
    }
    assert!(root.join("keep.txt").exists());
    // A clean tree: nothing to remove, and success.
    program("clean-dir")
        .arg("-r")
        .arg(&root)
        .assert()
        .code(0)
        .stdout("removed 0 files\n");
}

/// clean-dir refuses PATH as remove-empty-dir does: an unsafe folder, or
/// one inside it, with 1 ("not cleaned"); a path that does not exist or is
/// not a directory with 2 ("error"); nothing is removed.
#[test]
fn clean_dir_refuses_its_target() {
    let (_guard, root) = fresh();
    let trash = root.join(".Trashes");
    fs::create_dir_all(trash.join("501")).expect("create a Trash");
    fs::write(trash.join("a.temp"), b"").expect("create a file");
    for target in [trash.clone(), trash.join("501")] {
        program("clean-dir")
            .arg("-r")
            .arg(&target)
            .assert()
            .code(1)
            .stdout("")
            .stderr(predicate::str::starts_with("clean-dir: not cleaned: "));
    }
    assert!(trash.join("a.temp").exists());
    program("clean-dir")
        .arg(root.join("missing"))
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicate::str::starts_with("clean-dir: error: "));
    fs::write(root.join("file.temp"), b"").expect("create a file");
    program("clean-dir")
        .arg(root.join("file.temp"))
        .assert()
        .code(2)
        .stderr(predicate::str::starts_with("clean-dir: error: "));
    assert!(root.join("file.temp").exists());
    // A folder listed as not safe is never entered: no failure.
    program("clean-dir")
        .arg("-r")
        .arg(&root)
        .assert()
        .code(0)
        .stdout(cleaning_report("removed", &[root.join("file.temp")]));
    assert!(trash.join("a.temp").exists());
}

/// A cleaning that meets failures carries on, prints what it removed, then
/// their count and every failure on standard error, and exits with 3; the
/// dry run foresees the same failure.
#[cfg(unix)]
#[test]
fn clean_dir_carries_on_past_failures() {
    use std::os::unix::fs::PermissionsExt;
    let (_guard, root) = fresh();
    let locked = root.join("locked");
    fs::create_dir(&locked).expect("create a folder");
    fs::write(locked.join("b.temp"), b"").expect("create a file");
    fs::write(root.join("a.temp"), b"").expect("create a file");
    fs::write(root.join("c.temp"), b"").expect("create a file");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).expect("chmod 555");
    // The superuser writes in any folder: the failure cannot be staged.
    let probe = locked.join("probe");
    let restricted = fs::write(&probe, b"").is_err();
    let _ = fs::remove_file(&probe);
    let check = program("clean-dir")
        .arg("-rn")
        .arg(&root)
        .output()
        .expect("run");
    let output = program("clean-dir")
        .arg("-r")
        .arg(&root)
        .output()
        .expect("run");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    if !restricted {
        return;
    }
    let failure = format!(
        "I/O error on '{}': Permission denied (os error 13)",
        printed(&locked.join("b.temp"))
    );
    assert_eq!(check.status.code(), Some(3), "{}", errors_of(&check));
    assert_eq!(
        String::from_utf8(check.stdout.clone()).expect("UTF-8"),
        cleaning_report("would remove", &[root.join("a.temp"), root.join("c.temp")])
    );
    // The check foresees it in the words of the platform: on macOS the
    // system's answer to whether the file may be deleted, elsewhere the
    // folder that cannot be written.
    let foreseen = errors_of(&check);
    assert!(
        foreseen.starts_with(&format!(
            "clean-dir: incomplete: 1 failure\nclean-dir: would fail: I/O error on '{}': ",
            printed(&locked.join("b.temp"))
        )) && foreseen.lines().count() == 2,
        "{foreseen}"
    );
    assert_eq!(output.status.code(), Some(3), "{}", errors_of(&output));
    assert_eq!(
        String::from_utf8(output.stdout.clone()).expect("UTF-8"),
        cleaning_report("removed", &[root.join("a.temp"), root.join("c.temp")])
    );
    assert_eq!(
        errors_of(&output),
        format!("clean-dir: incomplete: 1 failure\nclean-dir: failed: {failure}\n")
    );
    assert!(locked.join("b.temp").exists() && !root.join("c.temp").exists());
}

/// On Windows, a cleaning that meets a junk file that another program holds
/// without sharing its deletion carries on, prints what it removed, then
/// the count of failures and the failure on standard error, and exits with
/// 3; the dry run foresees the same failure.
#[cfg(windows)]
#[test]
fn clean_dir_carries_on_past_a_file_held_open() {
    use std::os::windows::fs::OpenOptionsExt;
    /// `FILE_SHARE_READ`: the holder shares reading alone, not deletion.
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    let (_guard, root) = fresh();
    for name in ["a.temp", "b.temp", "c.temp"] {
        fs::write(root.join(name), b"").expect("create a file");
    }
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(root.join("b.temp"))
        .expect("hold b.temp");
    let check = program("clean-dir")
        .arg("-n")
        .arg(&root)
        .output()
        .expect("run");
    let output = program("clean-dir").arg(&root).output().expect("run");
    drop(held);
    for (run, verb, failed) in [
        (&check, "would remove", "would fail"),
        (&output, "removed", "failed"),
    ] {
        assert_eq!(run.status.code(), Some(3), "{}", errors_of(run));
        assert_eq!(
            String::from_utf8(run.stdout.clone()).expect("UTF-8"),
            cleaning_report(verb, &[root.join("a.temp"), root.join("c.temp")])
        );
        let errors = errors_of(run);
        assert!(
            errors.starts_with(&format!(
                "clean-dir: incomplete: 1 failure\nclean-dir: {failed}: I/O error on '{}': ",
                printed(&root.join("b.temp"))
            )) && errors.lines().count() == 2,
            "{errors}"
        );
    }
    assert!(root.join("b.temp").exists() && !root.join("c.temp").exists());
}

/// On macOS, `.` given from a current folder that lies deeper than macOS can
/// report (`MAXPATHLEN`, 1,024 bytes) is refused in words of its own, as the
/// Python package refuses it, and never as the C library's "Result too
/// large"; nothing is removed. The chain of folders is made, and entered,
/// a short name at a time, since no system call takes a path that long.
#[cfg(target_os = "macos")]
#[test]
fn paths_longer_than_macos_reports_are_refused_in_their_own_words() {
    let (_guard, root) = fresh();
    let name = "d".repeat(200);
    let levels = 1_024 / (name.len() + 1) + 1;
    let deepen = format!("for level in $(seq {levels}); do mkdir {name}; cd {name}; done");
    for program in ["clean-dir", "remove-empty-dir"] {
        let output = process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "set -e; cd \"$1\"; rm -rf {name}; {deepen}; : > a.temp; exec \"$2\" ."
            ))
            .arg("sh")
            .arg(&root)
            .arg(assert_cmd::cargo::cargo_bin(program))
            .env("LC_ALL", "en_GB.UTF-8")
            .output()
            .expect("run");
        assert_eq!(output.status.code(), Some(2), "{}", errors_of(&output));
        assert_eq!(
            errors_of(&output),
            format!(
                "{program}: error: I/O error on '.': its path is longer than macOS can report (MAXPATHLEN: 1,024 bytes, the terminating NUL included)\n"
            )
        );
    }
}

/// --unsafe makes clean-dir remove overridable files, and nothing that any
/// other unsafe rule matches. Where the option is suspended (see
/// [`said_suspended`]), nothing that it alone lets go is removed either, and
/// clean-dir says so.
#[test]
fn clean_dir_follows_unsafe() {
    let (_guard, root) = fresh();
    for file in ["report.bak", ".#report.bak", "notes.log"] {
        fs::write(root.join(file), b"").expect("create a file");
    }
    program("clean-dir")
        .arg(&root)
        .assert()
        .code(0)
        .stdout("removed 0 files\n");
    let output = program("clean-dir")
        .arg("--unsafe")
        .arg(&root)
        .output()
        .expect("run");
    let suspended = said_suspended(&output);
    let expected = if suspended {
        (
            Some(0),
            cleaning_report("removed", &[]),
            format!("clean-dir: {SUSPENDED}\n"),
        )
    } else {
        (
            Some(0),
            cleaning_report("removed", &[root.join("report.bak")]),
            String::new(),
        )
    };
    assert_eq!(outcome(&output), expected);
    assert_eq!(root.join("report.bak").exists(), suspended);
    assert!(root.join(".#report.bak").exists() && root.join("notes.log").exists());
}

/// On a Mac a `.DS_Store` beside a file that stays is kept; on every other
/// platform it goes.
#[test]
fn clean_dir_keeps_a_ds_store_on_a_mac_alone() {
    let (_guard, root) = fresh();
    fs::write(root.join(".DS_Store"), b"").expect("create a .DS_Store");
    fs::write(root.join("photo.jpg"), b"").expect("create a file");
    let expected = if cfg!(target_os = "macos") {
        cleaning_report("removed", &[])
    } else {
        cleaning_report("removed", &[root.join(".DS_Store")])
    };
    program("clean-dir")
        .arg(&root)
        .assert()
        .code(0)
        .stdout(expected);
    assert_eq!(root.join(".DS_Store").exists(), cfg!(target_os = "macos"));
}

/// The help of clean-dir says, prominently (in -h, and at the head of
/// --help), why a `.DS_Store` stays beside live files on a Mac, and that it
/// goes everywhere else; and what is removed, and the exit statuses.
#[test]
fn help_of_clean_dir_says_why_a_ds_store_stays_on_a_mac() {
    program("clean-dir").arg("-h").assert().code(0).stdout(
        predicate::str::contains("On a Mac a .DS_Store beside files that stay is kept: it holds the\nonly copy of their Finder comments that the Finder reads.")
            .and(predicate::str::contains("Exit status:").not()),
    );
    program("clean-dir").arg("--help").assert().code(0).stdout(
        predicate::str::contains(
            "Why clean-dir on a Mac keeps a .DS_Store beside files that stay:",
        )
        .and(predicate::str::contains(
            "com.apple.metadata:kMDItemFinderComment",
        ))
        .and(predicate::str::contains("but the Finder does\n  not read it"))
        .and(predicate::str::contains(
            "On every other platform,\n  where only a Mac would read it, a .DS_Store is plain junk and always goes.",
        ))
        .and(predicate::str::contains("no directory is\never removed"))
        .and(predicate::str::contains("A .tmp file older than 30 days"))
        .and(predicate::str::contains("A companion, ._NAME"))
        .and(predicate::str::contains("Exit status:"))
        .and(predicate::str::contains(
            "3  the cleaning met failures and carried on",
        )),
    );
}

/// A cleaning that has happened keeps its status when its result cannot
/// be written, and gives the result on standard error instead.
#[test]
fn broken_output_keeps_the_status_of_a_cleaning() {
    let (_guard, root) = fresh();
    fs::write(root.join("a.temp"), b"").expect("create a file");
    let output = plain("clean-dir")
        .arg(&root)
        .stdout(broken_pipe())
        .output()
        .expect("run");
    let errors = errors_of(&output);
    assert_eq!(output.status.code(), Some(0), "{errors}");
    assert!(!root.join("a.temp").exists(), "the cleaning happened");
    assert!(
        errors.ends_with("\nclean-dir: it would have printed: removed 1 file\n"),
        "{errors}"
    );
}

/// Counts follow the locale in clean-dir too.
#[test]
fn clean_dir_counts_follow_the_locale() {
    let (_guard, root) = fresh();
    for index in 0..1_234 {
        fs::write(root.join(format!("{index}.temp")), b"").expect("create a file");
    }
    let output = program("clean-dir")
        .arg("-n")
        .arg(&root)
        .output()
        .expect("run");
    let report = String::from_utf8(output.stdout).expect("UTF-8");
    assert!(report.ends_with("\nwould remove 1,234 files\n"), "{report}");
    assert_eq!(report.lines().count(), 1_235);
}

/// A junk file whose name holds a line feed is printed on one line, the
/// line feed escaped, so that it cannot forge a second line of the report;
/// a carriage return and an escape sequence (ESC [ 2 J clears the screen)
/// are escaped too, and never reach the terminal.
#[cfg(unix)]
#[test]
fn clean_dir_escapes_control_characters_in_names() {
    let (_guard, root) = fresh();
    fs::write(root.join("a\nb.temp"), b"").expect("create a file");
    let output = program("clean-dir").arg(&root).output().expect("run");
    assert_eq!(output.status.code(), Some(0), "{}", errors_of(&output));
    let report = String::from_utf8(output.stdout).expect("UTF-8");
    assert_eq!(
        report,
        format!("removed {}/a\\nb.temp\nremoved 1 file\n", printed(&root))
    );
    assert_eq!(report.lines().count(), 2, "{report}");
    assert!(!root.join("a\nb.temp").exists(), "the file was removed");
    fs::write(root.join("\x1b[2J\r.temp"), b"").expect("create a file");
    program("clean-dir")
        .arg("--dry-run")
        .arg(&root)
        .assert()
        .code(0)
        .stdout(format!(
            "would remove {}/\\x1b[2J\\r.temp\nwould remove 1 file\n",
            printed(&root)
        ))
        .stderr("");
}

/// A path named on standard error, by a refusal or an error, is escaped
/// there too, on its one line, by every program: a refused entry whose name
/// holds an escape sequence and a line feed; a refused target below a
/// folder whose name holds a line feed; and a path that holds a byte that
/// is not valid text, which is never shown as U+FFFD (a path that does not
/// exist, since macOS refuses to create such a name).
#[cfg(unix)]
#[test]
fn refusals_and_errors_escape_their_paths() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let (_guard, root) = fresh();
    let tree = root.join("tree");
    fs::create_dir(&tree).expect("create a folder");
    fs::write(tree.join("keep\x1b[2J\n.txt"), b"").expect("create a file");
    program("remove-empty-dir")
        .arg(&tree)
        .assert()
        .code(1)
        .stdout("")
        .stderr(format!(
            "remove-empty-dir: not removed: found non-junk entry '{}/keep\\x1b[2J\\n.txt': its name matches no junk rule\n",
            printed(&tree)
        ));
    let trashes = root.join("x\ny").join(".Trashes");
    fs::create_dir_all(&trashes).expect("create the folders");
    let output = program("clean-dir")
        .arg("-r")
        .arg(&trashes)
        .output()
        .expect("run");
    let errors = errors_of(&output);
    assert_eq!(output.status.code(), Some(1), "{errors}");
    assert!(
        errors.starts_with(&format!(
            "clean-dir: not cleaned: found non-junk entry '{}/x\\ny/.Trashes': directory name \".Trashes\" ",
            printed(&root)
        )),
        "{errors}"
    );
    assert_eq!(errors.lines().count(), 1, "{errors}");
    let absent = root.join(OsStr::from_bytes(b"absent\xff\n"));
    for name in PROGRAMS {
        program(name)
            .arg(&absent)
            .assert()
            .code(2)
            .stdout("")
            .stderr(format!(
                "{name}: error: path does not exist: '{}/absent\\xff\\n'\n",
                printed(&root)
            ));
    }
}

/// Every program says in --help that the paths it prints are escaped, and
/// how, in the same words.
#[test]
fn help_says_that_paths_are_escaped() {
    for name in PROGRAMS {
        let output = program(name).arg("--help").output().expect("run");
        let text = String::from_utf8(output.stdout).expect("UTF-8 output");
        // The words, whatever the lines they are wrapped on.
        let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            words.contains(
                r"In every path printed, control characters, line and paragraph separators, bidirectional controls and whatever is not valid text are escaped (\n, \r, \t, \xHH, \u{...}), and a backslash that would begin an escape is doubled, so that no name can break a line, reorder it, or drive the terminal."
            ),
            "{name}: {text}"
        );
    }
}

/// Interrupted part-way by `SIGINT`, `SIGTERM` or `SIGHUP`, `clean-dir`
/// stops between two removals: it has printed every file that it removed,
/// and nothing that it did not, then their count, and it exits with the
/// status of the signal (130, 143, 129). Killed by the signal itself, it
/// lost its last line about half the time (the second review of 0.4.0).
/// Real signals, sent once the first removal has been printed.
#[cfg(unix)]
#[test]
fn interrupted_cleanings_print_every_removal() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    use rustix::process::{Pid, Signal, kill_process};

    for (signal, status) in [(Signal::INT, 130), (Signal::TERM, 143), (Signal::HUP, 129)] {
        let (_guard, root) = fresh();
        let names: Vec<String> = (0..20_000)
            .map(|index| format!("f{index:06}.temp"))
            .collect();
        for name in &names {
            fs::write(root.join(name), b"").expect("create a file");
        }
        let mut child = plain("clean-dir")
            .arg(&root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run clean-dir");
        let mut lines = BufReader::new(child.stdout.take().expect("its output")).lines();
        let first = lines.next().expect("a first line").expect("text");
        kill_process(Pid::from_child(&child), signal).expect("send the signal");
        let mut printed: Vec<String> = vec![first];
        printed.extend(lines.map(|line| line.expect("text")));
        let output = child.wait_with_output().expect("wait for it");
        assert_eq!(output.status.code(), Some(status), "{signal:?}");
        let count = printed.pop().expect("the count");
        let removed: Vec<&str> = printed
            .iter()
            .map(|line| line.strip_prefix("removed ").expect("a removal"))
            .collect();
        let gone: Vec<String> = names
            .iter()
            .filter(|name| !root.join(name).exists())
            .map(|name| root.join(name).display().to_string())
            .collect();
        assert_eq!(
            removed, gone,
            "{signal:?}: every removal printed, and no other"
        );
        assert!(gone.len() < names.len(), "{signal:?}: stopped part-way");
        let digits: String = count.chars().filter(char::is_ascii_digit).collect();
        assert_eq!(digits, gone.len().to_string(), "{count}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(&format!(
                "clean-dir: interrupted by signal {}",
                signal.as_raw()
            )),
            "{output:?}"
        );
    }
}

/// Interrupted part-way by `SIGINT`, `remove-empty-dir` stops between two
/// entries, reports what it removed, and exits with 130.
#[cfg(unix)]
#[test]
fn interrupted_removals_report_what_they_removed() {
    use std::process::Stdio;

    use rustix::process::{Pid, Signal, kill_process};

    let (_guard, root) = fresh();
    let total = 20_000;
    for index in 0..total {
        fs::write(root.join(format!("f{index:06}.temp")), b"").expect("create a file");
    }
    let child = plain("remove-empty-dir")
        .arg(&root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run remove-empty-dir");
    // Once the removal has begun to delete, and before it has done.
    while fs::read_dir(&root).map_or(0, Iterator::count) == total {
        std::thread::yield_now();
    }
    kill_process(Pid::from_child(&child), Signal::INT).expect("send the signal");
    let output = child.wait_with_output().expect("wait for it");
    let errors = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(130), "{errors}");
    assert!(
        errors.contains("remove-empty-dir: interrupted by signal 2"),
        "{errors}"
    );
    // Unless the signal came as the last removal ended, it stopped part-way.
    if root.exists() {
        assert!(
            errors.contains("removal stopped after removing"),
            "{errors}"
        );
    }
}
