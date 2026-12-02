/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * Conformance tests: the cases of data/conformance.toml, which the Python
 * package junk-cleaner must also pass, run against the Rust crate.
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

//! Conformance tests shared with the Python package.
//!
//! Each case of `data/conformance.toml` states an expected behaviour; the
//! Python test suite reads a byte-identical copy of the same file, so the
//! two implementations are held to one specification. Every failure is
//! collected before the test fails, so one run shows them all.

use std::fs;
use std::path::Path;

use jetsam::{
    JetsamError, NameVerdict, NonJunkReason, Options, classify, classify_directory_name,
    classify_name, remove_empty_dir,
};
use serde::Deserialize;

/// The `[meta]` table of the conformance file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    /// The schema version; must be 4, the version of the data files.
    schema: i64,
    /// The kind of the file; must be "conformance".
    kind: String,
}

/// A `[[name]]` or `[[dirname]]` case: the classification of a name.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NameCase {
    /// The name to classify.
    name: String,
    /// The expected verdict: "junk", "unsafe", "companion" or "unlisted".
    verdict: String,
    /// The expected kind of the deciding rule, absent when unlisted.
    rule: Option<String>,
    /// The expected key of the deciding rule, absent when unlisted.
    key: Option<String>,
}

/// A `[[file]]` case: the classification of a file on disk, beside others.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileCase {
    /// What the case shows.
    description: String,
    /// The folder's contents: names ending in "/" are folders.
    entries: Vec<String>,
    /// The file to classify.
    file: String,
    /// The expected verdict.
    verdict: String,
}

/// A `[[tree]]` case: the removal of a directory tree.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TreeCase {
    /// What the case shows.
    description: String,
    /// The path of the directory to remove, relative to a fresh folder
    /// ("t" when absent); the folders above it are created first.
    target: Option<String>,
    /// The tree: names ending in "/" are directories, others empty files.
    entries: Vec<String>,
    /// Whether the removal is recursive.
    recursive: bool,
    /// "removed" or "contains-non-junk".
    expect: String,
    /// When removed: the directories removed.
    directories: Option<usize>,
    /// When removed: the files removed.
    files: Option<usize>,
    /// When refused: the first offending entry, "/"-separated.
    entry: Option<String>,
    /// When refused: why the entry is not junk.
    reason: Option<String>,
}

/// The whole conformance file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Conformance {
    /// The `[meta]` table.
    meta: Meta,
    /// The file-name cases.
    name: Vec<NameCase>,
    /// The directory-name cases.
    dirname: Vec<NameCase>,
    /// The cases of files on disk.
    file: Vec<FileCase>,
    /// The tree cases.
    tree: Vec<TreeCase>,
}

/// Reads and parses the conformance file.
fn load() -> Conformance {
    let conformance: Conformance = toml::from_str(include_str!("../data/conformance.toml"))
        .expect("the conformance file parses");
    assert_eq!(conformance.meta.schema, 4);
    assert_eq!(conformance.meta.kind, "conformance");
    conformance
}

/// The name of a verdict in the vocabulary of the conformance file.
fn verdict_name(verdict: NameVerdict) -> &'static str {
    match verdict {
        NameVerdict::Junk(_) => "junk",
        NameVerdict::Unsafe(_) => "unsafe",
        NameVerdict::Companion(_) => "companion",
        NameVerdict::Describer(_) => "describer",
        NameVerdict::Unlisted => "unlisted",
        // NameVerdict may grow; a new verdict must be added to the
        // conformance vocabulary before a case can expect it.
        #[allow(unreachable_patterns)]
        _ => "unknown",
    }
}

/// Describes a verdict as (verdict, rule kind, rule key).
fn describe(verdict: NameVerdict) -> (&'static str, Option<String>, Option<String>) {
    let rule = verdict.rule();
    (
        verdict_name(verdict),
        rule.map(|rule| rule.kind.as_str().to_owned()),
        rule.map(|rule| rule.key.to_owned()),
    )
}

/// Runs name cases with a classifier, returning the mismatches.
fn check_names(cases: &[NameCase], classify: fn(&str) -> NameVerdict) -> Vec<String> {
    cases
        .iter()
        .filter_map(|case| {
            let actual = describe(classify(&case.name));
            let expected = (case.verdict.as_str(), case.rule.clone(), case.key.clone());
            (actual != expected)
                .then(|| format!("{:?}: expected {expected:?}, got {actual:?}", case.name))
        })
        .collect()
}

/// Builds `entries` (names ending in "/" are folders) inside `root`.
fn build(root: &Path, entries: &[String]) {
    for entry in entries {
        let path = root.join(Path::new(entry.trim_end_matches('/')));
        if entry.ends_with('/') {
            fs::create_dir_all(&path).expect("create a directory");
        } else {
            fs::write(&path, b"").expect("create a file");
        }
    }
}

/// Every file-name case classifies as the file says.
#[test]
fn names_classify_as_specified() {
    let conformance = load();
    assert!(
        conformance.name.len() >= 50,
        "the name cases are unexpectedly few"
    );
    let failures = check_names(&conformance.name, |name| classify_name(name));
    assert!(
        failures.is_empty(),
        "conformance failures:\n{}",
        failures.join("\n")
    );
}

/// Every directory-name case classifies as the file says.
#[test]
fn directory_names_classify_as_specified() {
    let conformance = load();
    assert!(
        conformance.dirname.len() >= 10,
        "the dirname cases are unexpectedly few"
    );
    let failures = check_names(&conformance.dirname, |name| classify_directory_name(name));
    assert!(
        failures.is_empty(),
        "conformance failures:\n{}",
        failures.join("\n")
    );
}

/// Every file on disk classifies as the file says, its neighbours included.
#[test]
fn files_classify_as_specified() {
    let conformance = load();
    assert!(
        conformance.file.len() >= 10,
        "the file cases are unexpectedly few"
    );
    let failures: Vec<_> = conformance
        .file
        .iter()
        .filter_map(|case| {
            // A fresh folder per case, so that cases cannot see each other.
            let guard = tempfile::tempdir().expect("a temporary directory");
            build(guard.path(), &case.entries);
            let actual = classify(guard.path().join(&case.file)).map_or_else(
                |error| format!("error {error}"),
                |verdict| verdict_name(verdict).to_owned(),
            );
            (actual != case.verdict).then(|| {
                format!(
                    "{}: expected {:?}, got {actual:?}",
                    case.description, case.verdict
                )
            })
        })
        .collect();
    assert!(
        failures.is_empty(),
        "conformance failures:\n{}",
        failures.join("\n")
    );
}

/// The name of a reason in the vocabulary of the conformance file.
fn reason_name(reason: NonJunkReason) -> &'static str {
    match reason {
        NonJunkReason::Unlisted => "unlisted",
        NonJunkReason::Unsafe(_) => "unsafe",
        NonJunkReason::NotRegular(_) => "not-regular",
        NonJunkReason::Subdirectory => "subdirectory",
        NonJunkReason::MountPoint => "mount-point",
        NonJunkReason::Accompanies(_) => "accompanies",
        NonJunkReason::InsideUnsafe(_) => "inside-unsafe",
        // Only Windows reports named data streams, and no case can stage
        // them portably; the word is in the vocabulary all the same, so that
        // both implementations name the reason alike.
        NonJunkReason::NamedStreams => "named-streams",
        // NonJunkReason is non-exhaustive; a new reason must be added to the
        // conformance vocabulary before a case can expect it.
        _ => "unknown",
    }
}

/// Runs one tree case, returning a description of any mismatch.
fn run_tree_case(case: &TreeCase) -> Option<String> {
    let guard = tempfile::tempdir().expect("a temporary directory");
    let root = guard
        .path()
        .join(Path::new(case.target.as_deref().unwrap_or("t")));
    fs::create_dir_all(&root).expect("create the tree root");
    build(&root, &case.entries);
    let result = remove_empty_dir(&root, &Options::new().recursive(case.recursive));
    let actual = match &result {
        Ok(outcome) => format!(
            "removed {} {}",
            outcome.directories_removed, outcome.files_removed
        ),
        Err(JetsamError::ContainsNonJunk { path, reason }) => {
            // The entry is reported relative to the tree, with "/" between
            // components whatever the platform's separator.
            let relative = path.strip_prefix(&root).expect("inside the tree");
            let entry: Vec<_> = relative
                .components()
                .map(|component| component.as_os_str().to_string_lossy())
                .collect();
            format!(
                "contains-non-junk {} {}",
                entry.join("/"),
                reason_name(*reason)
            )
        }
        Err(other) => format!("error {other}"),
    };
    let expected = match case.expect.as_str() {
        "removed" => format!(
            "removed {} {}",
            case.directories.expect("directories"),
            case.files.expect("files")
        ),
        _ => format!(
            "contains-non-junk {} {}",
            case.entry.as_deref().expect("entry"),
            case.reason.as_deref().expect("reason")
        ),
    };
    // A removed tree must be gone; a refused tree must be untouched.
    let intact = case
        .entries
        .iter()
        .all(|entry| root.join(Path::new(entry.trim_end_matches('/'))).exists());
    let consistent = if result.is_ok() {
        !root.exists()
    } else {
        intact
    };
    (actual != expected || !consistent).then(|| {
        format!(
            "{}: expected {expected:?}, got {actual:?}{}",
            case.description,
            if consistent {
                ""
            } else {
                " (the tree was not left as promised)"
            }
        )
    })
}

/// Every tree case removes or refuses as the file says, leaving the tree
/// gone or untouched.
#[test]
fn trees_remove_as_specified() {
    let conformance = load();
    assert!(
        conformance.tree.len() >= 24,
        "the tree cases are unexpectedly few"
    );
    let failures: Vec<_> = conformance.tree.iter().filter_map(run_tree_case).collect();
    assert!(
        failures.is_empty(),
        "conformance failures:\n{}",
        failures.join("\n")
    );
}
