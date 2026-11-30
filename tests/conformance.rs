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
//! two implementations are held to one specification.

use std::fs;
use std::path::Path;

use jetsam::{JetsamError, NameVerdict, NonJunkReason, classify_name, remove_empty_dir};
use serde::Deserialize;

/// The `[meta]` table of the conformance file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    /// The schema version; must be 1.
    schema: i64,
    /// The kind of the file; must be "conformance".
    kind: String,
}

/// One `[[name]]` case: the classification of a file name.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NameCase {
    /// The file name to classify.
    name: String,
    /// The expected verdict: "junk", "unsafe" or "unlisted".
    verdict: String,
    /// The expected kind of the deciding rule, absent when unlisted.
    rule: Option<String>,
    /// The expected key of the deciding rule, absent when unlisted.
    key: Option<String>,
}

/// One `[[tree]]` case: the removal of a directory tree.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TreeCase {
    /// What the case shows.
    description: String,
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
    /// The name cases.
    name: Vec<NameCase>,
    /// The tree cases.
    tree: Vec<TreeCase>,
}

/// Reads and parses the conformance file.
fn load() -> Conformance {
    let conformance: Conformance = toml::from_str(include_str!("../data/conformance.toml"))
        .expect("the conformance file parses");
    assert_eq!(conformance.meta.schema, 1);
    assert_eq!(conformance.meta.kind, "conformance");
    conformance
}

/// Describes a verdict in the vocabulary of the conformance file.
fn describe(verdict: NameVerdict) -> (&'static str, Option<String>, Option<String>) {
    let label = match verdict {
        NameVerdict::Junk(_) => "junk",
        NameVerdict::Unsafe(_) => "unsafe",
        NameVerdict::Unlisted => "unlisted",
    };
    let rule = verdict.rule();
    (
        label,
        rule.map(|rule| rule.kind.as_str().to_owned()),
        rule.map(|rule| rule.key.to_owned()),
    )
}

/// Every name case classifies as the file says.
#[test]
fn names_classify_as_specified() {
    let conformance = load();
    assert!(
        conformance.name.len() >= 40,
        "the name cases are unexpectedly few"
    );
    let mut failures = Vec::new();
    for case in &conformance.name {
        let actual = describe(classify_name(&case.name));
        let expected = (case.verdict.as_str(), case.rule.clone(), case.key.clone());
        if actual != expected {
            failures.push(format!(
                "{:?}: expected {expected:?}, got {actual:?}",
                case.name
            ));
        }
    }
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
        _ => "unknown",
    }
}

/// Runs one tree case, returning a description of any mismatch.
fn run_tree_case(case: &TreeCase) -> Option<String> {
    let guard = tempfile::tempdir().expect("a temporary directory");
    let root = guard.path().join("t");
    fs::create_dir(&root).expect("create the tree root");
    for entry in &case.entries {
        let path = root.join(Path::new(entry.trim_end_matches('/')));
        if entry.ends_with('/') {
            fs::create_dir_all(&path).expect("create a directory");
        } else {
            fs::write(&path, b"").expect("create a file");
        }
    }
    let result = remove_empty_dir(&root, case.recursive);
    let actual = match &result {
        Ok(outcome) => format!(
            "removed {} {}",
            outcome.directories_removed, outcome.files_removed
        ),
        Err(JetsamError::ContainsNonJunk { path, reason }) => {
            let relative = path.strip_prefix(&root).expect("inside the tree");
            let entry: Vec<_> = relative
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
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
        conformance.tree.len() >= 12,
        "the tree cases are unexpectedly few"
    );
    let failures: Vec<_> = conformance.tree.iter().filter_map(run_tree_case).collect();
    assert!(
        failures.is_empty(),
        "conformance failures:\n{}",
        failures.join("\n")
    );
}
