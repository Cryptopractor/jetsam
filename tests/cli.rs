/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * Integration tests of the command-line programs is-junk-file and
 * remove-empty-dir: output, exit statuses, options and formatting.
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
use std::path::PathBuf;

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

/// The program `name`, run in the British English locale unless a test
/// sets another.
fn program(name: &str) -> Command {
    let mut command = Command::cargo_bin(name).expect("the program is built");
    // LC_ALL overrides every other locale variable, so the expected counts
    // ("1,234 files") do not depend on the machine the tests run on.
    command.env("LC_ALL", "en_GB.UTF-8");
    command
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

/// --explain names the rule, its category, its safety and its note.
#[test]
fn explain_names_the_rule() {
    let (_guard, root) = fresh();
    // One file of each verdict: safe by extension, unsafe by extension, safe
    // by exact name, and unlisted. Each prints the verdict, then one line of
    // explanation.
    for (name, status, second_line) in [
        ("a.temp", 0, "extension \"temp\", temp, safe to delete: "),
        (
            "Cargo.lock",
            1,
            "extension \"lock\", lock, not safe to delete: ",
        ),
        // A describer: the folder already holds Cargo.lock, which is not
        // junk, so the .DS_Store that may describe it is kept.
        (
            ".DS_Store",
            1,
            "file name \".DS_Store\", os-metadata, kept while its folder holds something it describes that is not junk: ",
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
        .stdout(predicate::str::starts_with(
            "true\npattern \"._*\", os-metadata, safe to delete: ",
        ));
    // Then with photo.jpg beside it: the companion now holds the metadata
    // of a file that is kept, so it is kept too.
    fs::write(root.join("photo.jpg"), b"").expect("create a file");
    program("is-junk-file")
        .arg("--explain")
        .arg(&companion)
        .assert()
        .code(1)
        .stdout(predicate::str::starts_with(
            "false\npattern \"._*\", os-metadata, kept while the file it accompanies is there and is not junk: ",
        ));
}

/// -v and --version print the version, the licence and the disclaimer.
#[test]
fn version_prints_the_licence() {
    // Both programs, both spellings: the version line, then the licence
    // and the warranty disclaimer, as every program of the project prints.
    for name in ["is-junk-file", "remove-empty-dir"] {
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
    for name in ["is-junk-file", "remove-empty-dir"] {
        for flag in ["-h", "--help"] {
            program(name).arg(flag).assert().code(0).stdout(
                predicate::str::contains("Usage:")
                    .and(predicate::str::contains("-v, --version"))
                    .and(predicate::str::contains("Licence GPLv3+")),
            );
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

/// Counts use the thousand separator of the locale.
#[test]
fn counts_follow_the_locale() {
    for (locale, expected) in [
        ("en_GB.UTF-8", "would remove 1 directory, 1,234 files\n"),
        ("de_DE.UTF-8", "would remove 1 directory, 1.234 files\n"),
    ] {
        let (_guard, root) = fresh();
        // 1,234 empty junk files: the smallest count that shows a separator.
        for index in 0..1_234 {
            fs::write(root.join(format!("{index}.temp")), b"").expect("create a file");
        }
        program("remove-empty-dir")
            .env("LC_ALL", locale)
            .arg("-n")
            .arg(&root)
            .assert()
            .code(0)
            .stdout(expected);
    }
}
