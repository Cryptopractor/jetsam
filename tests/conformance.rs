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

use jetsam::{NameVerdict, classify_name};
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

/// The whole conformance file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Conformance {
    /// The `[meta]` table.
    meta: Meta,
    /// The name cases.
    name: Vec<NameCase>,
}

/// Reads and parses the conformance file.
fn load() -> Conformance {
    let conformance: Conformance =
        toml::from_str(include_str!("../data/conformance.toml")).expect("the conformance file parses");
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
    assert!(conformance.name.len() >= 40, "the name cases are unexpectedly few");
    let mut failures = Vec::new();
    for case in &conformance.name {
        let actual = describe(classify_name(&case.name));
        let expected = (case.verdict.as_str(), case.rule.clone(), case.key.clone());
        if actual != expected {
            failures.push(format!("{:?}: expected {expected:?}, got {actual:?}", case.name));
        }
    }
    assert!(failures.is_empty(), "conformance failures:\n{}", failures.join("\n"));
}
