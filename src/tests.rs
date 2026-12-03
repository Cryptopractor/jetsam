/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The tests of the crate that span its modules: the conformance cases of
 * data/conformance.toml, which the Python package junk-cleaner must also
 * pass, run with the platform, the options and the clock of each case.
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

//! The tests of the crate that span its modules: the conformance tests
//! shared with the Python package.
//!
//! Each case of `data/conformance.toml` states an expected behaviour; the
//! Python test suite reads a byte-identical copy of the same file, so the
//! two implementations are held to one specification. The runner lives in
//! the crate, not among the integration tests, because a case names its
//! platform (`platform`, schema 5), its options (`unsafe`) and its clock
//! (`age-hours`), which the judgement takes as inputs of its own and the
//! public functions read from the machine: so every case runs on every
//! platform, a case without `platform` once as macOS and once as any other
//! platform. Every failure is collected before the test fails, so one run
//! shows them all.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use serde::Deserialize;

use crate::data::Platform;
use crate::error::{JetsamError, NonJunkReason};
use crate::is_junk::{
    AgeBy, Judge, NameVerdict, classify_aged, classify_directory_bytes, classify_listed,
};
use crate::options::Options;
use crate::pending::Pending;

/// The `[meta]` table of the conformance file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    /// The schema version; must be 5, the version of the data files.
    schema: i64,
    /// The kind of the file; must be "conformance".
    kind: String,
}

/// A platform in the vocabulary of the conformance file.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum PlatformName {
    /// macOS, where `.DS_Store` and `._NAME` keep their protection.
    Macos,
    /// Any other platform.
    Other,
}

/// What every case may say of the judgement it is run under.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Under {
    /// "macos" or "other": the platform the case holds on; absent, it holds
    /// on both, and is run under each.
    platform: Option<PlatformName>,
    /// Whether the unsafe option is given (false when absent).
    #[serde(default, rename = "unsafe")]
    allow_unsafe: bool,
    /// The age of every file of the case, in hours: the runner sets the
    /// modification time of each file it makes that far back, its change
    /// and creation times staying those of now (the owner's decision 15:
    /// they no longer matter); for a name case, the age of the name's file.
    /// Absent: the files are as old as they are (seconds), and a name has
    /// no age.
    #[serde(rename = "age-hours")]
    age_hours: Option<u64>,
    /// How many whole minutes later than now the case is judged: every time
    /// of every file, its change and creation times included, is then that
    /// much older (a `._NAME` read for its content goes only once the
    /// newest of its times is more than ten minutes old: its quiet period).
    /// Absent: judged now.
    #[serde(default, rename = "minutes-later")]
    minutes_later: u64,
}

impl Under {
    /// The platforms the case is run under.
    fn hosts(&self) -> Vec<Option<Platform>> {
        match self.platform {
            None => vec![Some(Platform::MacOs), None],
            Some(PlatformName::Macos) => vec![Some(Platform::MacOs)],
            Some(PlatformName::Other) => vec![None],
        }
    }

    /// The judgement of the case on `host`, with its clock: now, or as many
    /// minutes later as the case says.
    fn judge(&self, host: Option<Platform>, recursive: bool) -> Judge {
        Judge {
            options: Options::new()
                .recursive(recursive)
                .allow_unsafe(self.allow_unsafe),
            host,
            now: SystemTime::now() + Duration::from_secs(self.minutes_later * 60),
            age_by: AgeBy::Modified,
        }
    }

    /// The age the case gives its files (zero when it gives none).
    fn age(&self) -> Duration {
        Duration::from_secs(self.age_hours.unwrap_or(0) * 3_600)
    }
}

/// The name of a platform in the vocabulary of the conformance file.
fn host_name(host: Option<Platform>) -> &'static str {
    if host.is_some() { "macos" } else { "other" }
}

/// A `[[name]]` or `[[dirname]]` case: the classification of a name.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NameCase {
    /// The name to classify.
    name: String,
    /// The expected verdict: "junk", "unsafe", "companion", "describer"
    /// or "unlisted".
    verdict: String,
    /// The expected kind of the deciding rule, absent when unlisted.
    rule: Option<String>,
    /// The expected key of the deciding rule, absent when unlisted.
    key: Option<String>,
    /// The platform, options and age of the case.
    #[serde(flatten)]
    under: Under,
}

/// A `[[file]]` case: the classification of a file on disk, beside others.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileCase {
    /// What the case shows.
    description: String,
    /// The folder's contents: names ending in "/" are folders.
    entries: Vec<String>,
    /// The bytes of some of the files, in hexadecimal (the others are
    /// empty).
    #[serde(default)]
    contents: BTreeMap<String, String>,
    /// The entries that the injected list of reboot operations names (see
    /// `crate::pending`), as Windows lists them; none when absent.
    #[serde(default)]
    listed: Vec<String>,
    /// The file to classify.
    file: String,
    /// The expected verdict.
    verdict: String,
    /// The platform, options and age of the case.
    #[serde(flatten)]
    under: Under,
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
    /// The tree: names ending in "/" are directories, others files.
    entries: Vec<String>,
    /// The bytes of some of the files, in hexadecimal.
    #[serde(default)]
    contents: BTreeMap<String, String>,
    /// The entries that the injected list of reboot operations names (see
    /// `crate::pending`), as Windows lists them; none when absent.
    #[serde(default)]
    listed: Vec<String>,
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
    /// The platform, options and age of the case.
    #[serde(flatten)]
    under: Under,
}

/// A `[[clean]]` case: the cleaning of a directory tree (schema 5).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CleanCase {
    /// What the case shows.
    description: String,
    /// The path of the directory to clean, relative to a fresh folder ("t"
    /// when absent); the folders above it are created first.
    target: Option<String>,
    /// The tree: names ending in "/" are directories, others files.
    entries: Vec<String>,
    /// The bytes of some of the files, in hexadecimal.
    #[serde(default)]
    contents: BTreeMap<String, String>,
    /// The entries that the injected list of reboot operations names (see
    /// `crate::pending`), as Windows lists them; none when absent.
    #[serde(default)]
    listed: Vec<String>,
    /// Whether the cleaning is recursive.
    recursive: bool,
    /// "cleaned" or "contains-non-junk" (the target refused).
    expect: String,
    /// When cleaned: the files removed, "/"-separated, in the order met.
    removed: Option<Vec<String>>,
    /// When refused: the offending entry, "/"-separated ("" for the
    /// target itself).
    entry: Option<String>,
    /// When refused: why.
    reason: Option<String>,
    /// The platform, options and age of the case.
    #[serde(flatten)]
    under: Under,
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
    /// The removal cases.
    tree: Vec<TreeCase>,
    /// The cleaning cases.
    clean: Vec<CleanCase>,
}

/// Reads and parses the conformance file.
fn load() -> Conformance {
    let conformance: Conformance = toml::from_str(include_str!("../data/conformance.toml"))
        .expect("the conformance file parses");
    assert_eq!(conformance.meta.schema, 5);
    assert_eq!(conformance.meta.kind, "conformance");
    conformance
}

/// The name of a verdict in the vocabulary of the conformance file.
const fn verdict_name(verdict: NameVerdict) -> &'static str {
    match verdict {
        NameVerdict::Junk(_) => "junk",
        NameVerdict::Unsafe(_) => "unsafe",
        NameVerdict::Companion(_) => "companion",
        NameVerdict::Describer(_) => "describer",
        NameVerdict::Unlisted => "unlisted",
        NameVerdict::PendingReboot => "pending-reboot",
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

/// The name of a reason in the vocabulary of the conformance file.
const fn reason_name(reason: NonJunkReason) -> &'static str {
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
        // Only Windows has a list of reboot operations, which no case can
        // stage portably; the word is in the vocabulary all the same.
        NonJunkReason::PendingReboot => "pending-reboot",
        NonJunkReason::UnsafeSuspended(_) => "unsafe-suspended",
    }
}

/// The bytes of a hexadecimal text of the conformance file.
fn unhex(text: &str) -> Vec<u8> {
    assert!(
        text.len().is_multiple_of(2),
        "odd hexadecimal text in the conformance file"
    );
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal digits"))
        .collect()
}

/// Builds `entries` (names ending in "/" are folders) inside `root`, the
/// files with their `contents` (empty when none is given), each last
/// modified `age` ago.
fn build(root: &Path, entries: &[String], contents: &BTreeMap<String, String>, age: Duration) {
    for name in contents.keys() {
        assert!(
            entries.contains(name),
            "contents given for {name:?}, which is no entry"
        );
    }
    for entry in entries {
        let path = root.join(Path::new(entry.trim_end_matches('/')));
        if entry.ends_with('/') {
            fs::create_dir_all(&path).expect("create a directory");
        } else {
            let bytes = contents
                .get(entry)
                .map(|text| unhex(text))
                .unwrap_or_default();
            fs::write(&path, bytes).expect("create a file");
            fs::File::options()
                .write(true)
                .open(&path)
                .and_then(|file| file.set_modified(SystemTime::now() - age))
                .expect("set the modification time");
        }
    }
}

/// The list of reboot operations that names the entries `listed` of the
/// tree at `root`, as the system would (on Windows by their NT paths, `\??\`
/// before each; elsewhere, where no system has the list, by their paths),
/// each examined and resolved as `crate::pending::prepare` does. An entry
/// of the conformance file separates its components with `/`, which in an
/// NT path is no separator: the path is joined from its components, as
/// `MoveFileEx` writes every separator as `\` (a folder's final `/` goes).
fn listing(root: &Path, listed: &[String]) -> Pending {
    let prefix = if cfg!(windows) { r"\??\" } else { "" };
    let paths: Vec<Vec<u16>> = listed
        .iter()
        .map(|entry| {
            let path = entry
                .split('/')
                .filter(|component| !component.is_empty())
                .fold(root.to_path_buf(), |path, component| path.join(component));
            prefix
                .encode_utf16()
                .chain(path.to_string_lossy().encode_utf16())
                .collect()
        })
        .collect();
    Pending::resolved(&paths, crate::remove_empty::identity_at, |path| {
        fs::canonicalize(path).ok()
    })
}

/// A path inside `root` in the vocabulary of the conformance file: its
/// components joined by "/" ("" for `root` itself).
fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("inside the tree")
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// A fresh folder holding the tree of a case below `target` ("t" when
/// absent), and the path of the target.
fn fresh(
    target: Option<&str>,
    entries: &[String],
    contents: &BTreeMap<String, String>,
    age: Duration,
) -> (tempfile::TempDir, std::path::PathBuf) {
    let guard = tempfile::tempdir().expect("a temporary directory");
    let root = guard.path().join(Path::new(target.unwrap_or("t")));
    fs::create_dir_all(&root).expect("create the tree root");
    build(&root, entries, contents, age);
    (guard, root)
}

/// Runs name cases with a classifier of (name, judge, age), returning the
/// mismatches.
fn check_names(
    cases: &[NameCase],
    classify: fn(&[u8], Judge, Option<Duration>) -> NameVerdict,
) -> Vec<String> {
    let mut failures = Vec::new();
    for case in cases {
        for host in case.under.hosts() {
            let age = case.under.age_hours.map(|_| case.under.age());
            let actual = describe(classify(
                case.name.as_bytes(),
                case.under.judge(host, false),
                age,
            ));
            let expected = (case.verdict.as_str(), case.rule.clone(), case.key.clone());
            if actual != expected {
                failures.push(format!(
                    "{:?} ({}): expected {expected:?}, got {actual:?}",
                    case.name,
                    host_name(host)
                ));
            }
        }
    }
    failures
}

/// Fails with every mismatch, if there is any.
fn conform(failures: &[String]) {
    assert!(
        failures.is_empty(),
        "conformance failures:\n{}",
        failures.join("\n")
    );
}

/// Every file-name case classifies as the file says.
#[test]
fn names_classify_as_specified() {
    let conformance = load();
    assert!(
        conformance.name.len() >= 50,
        "the name cases are unexpectedly few"
    );
    conform(&check_names(&conformance.name, classify_aged));
}

/// Every directory-name case classifies as the file says (the options and
/// the age never change a folder's verdict).
#[test]
fn directory_names_classify_as_specified() {
    let conformance = load();
    assert!(
        conformance.dirname.len() >= 10,
        "the dirname cases are unexpectedly few"
    );
    conform(&check_names(&conformance.dirname, |name, judge, _| {
        classify_directory_bytes(name, judge.host)
    }));
}

/// Every file on disk classifies as the file says, its neighbours included.
#[test]
fn files_classify_as_specified() {
    let conformance = load();
    assert!(
        conformance.file.len() >= 10,
        "the file cases are unexpectedly few"
    );
    let mut failures = Vec::new();
    for case in &conformance.file {
        for host in case.under.hosts() {
            // A fresh folder per case, so that cases cannot see each other.
            let guard = tempfile::tempdir().expect("a temporary directory");
            build(
                guard.path(),
                &case.entries,
                &case.contents,
                case.under.age(),
            );
            let actual = classify_listed(
                &guard.path().join(&case.file),
                case.under.judge(host, false),
                &listing(guard.path(), &case.listed),
            )
            .map_or_else(
                |error| format!("error {error}"),
                |verdict| verdict_name(verdict).to_owned(),
            );
            if actual != case.verdict {
                failures.push(format!(
                    "{} ({}): expected {:?}, got {actual:?}",
                    case.description,
                    host_name(host),
                    case.verdict
                ));
            }
        }
    }
    conform(&failures);
}

/// Runs one tree case on `host`, returning a description of any mismatch.
fn run_tree_case(case: &TreeCase, host: Option<Platform>) -> Option<String> {
    let (_guard, root) = fresh(
        case.target.as_deref(),
        &case.entries,
        &case.contents,
        case.under.age(),
    );
    let result = crate::remove_empty::remove_listed(
        &root,
        case.under.judge(host, case.recursive),
        true,
        listing(&root, &case.listed),
    );
    let actual = match &result {
        Ok(outcome) => format!(
            "removed {} {}",
            outcome.directories_removed, outcome.files_removed
        ),
        Err(JetsamError::ContainsNonJunk { path, reason }) => format!(
            "contains-non-junk {} {}",
            relative(&root, path),
            reason_name(*reason)
        ),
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
            "{} ({}): expected {expected:?}, got {actual:?}{}",
            case.description,
            host_name(host),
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
    let failures: Vec<_> = conformance
        .tree
        .iter()
        .flat_map(|case| {
            case.under
                .hosts()
                .into_iter()
                .filter_map(|host| run_tree_case(case, host))
        })
        .collect();
    conform(&failures);
}

/// Runs one cleaning case on `host`: the check first, which must report
/// exactly what the cleaning then removes and remove nothing, then the
/// cleaning, which must remove those files alone, in that order, and keep
/// every folder; returns a description of any mismatch.
fn run_clean_case(case: &CleanCase, host: Option<Platform>) -> Option<String> {
    let (_guard, root) = fresh(
        case.target.as_deref(),
        &case.entries,
        &case.contents,
        case.under.age(),
    );
    let judge = case.under.judge(host, case.recursive);
    let render = |result: &crate::error::Result<crate::clean::CleanOutcome>| match result {
        Ok(cleaned) => format!(
            "cleaned {:?}",
            cleaned
                .removed
                .iter()
                .map(|path| relative(&root, path))
                .collect::<Vec<_>>()
        ),
        Err(JetsamError::ContainsNonJunk { path, reason }) => format!(
            "contains-non-junk {} {}",
            relative(&root, path),
            reason_name(*reason)
        ),
        Err(other) => format!("error {other}"),
    };
    let expected = match case.expect.as_str() {
        "cleaned" => format!("cleaned {:?}", case.removed.as_ref().expect("removed")),
        _ => format!(
            "contains-non-junk {} {}",
            case.entry.as_deref().expect("entry"),
            case.reason.as_deref().expect("reason")
        ),
    };
    let checked = render(&crate::remove_empty::clean_listed(
        &root,
        judge,
        false,
        listing(&root, &case.listed),
    ));
    let untouched = case
        .entries
        .iter()
        .all(|entry| root.join(Path::new(entry.trim_end_matches('/'))).exists());
    let cleaned = render(&crate::remove_empty::clean_listed(
        &root,
        judge,
        true,
        listing(&root, &case.listed),
    ));
    // What was removed is gone; everything else, every folder included,
    // is where it was.
    let removed = case.removed.clone().unwrap_or_default();
    let left = case.entries.iter().all(|entry| {
        let name = entry.trim_end_matches('/');
        root.join(Path::new(name)).exists() != removed.iter().any(|gone| gone == name)
    });
    let mut problems = Vec::new();
    if checked != expected {
        problems.push(format!("the check gave {checked:?}"));
    }
    if !untouched {
        problems.push("the check removed something".to_owned());
    }
    if cleaned != expected {
        problems.push(format!("the cleaning gave {cleaned:?}"));
    }
    if !left || !root.is_dir() {
        problems.push("the tree was not left as promised".to_owned());
    }
    (!problems.is_empty()).then(|| {
        format!(
            "{} ({}): expected {expected:?}; {}",
            case.description,
            host_name(host),
            problems.join("; ")
        )
    })
}

/// Every cleaning case removes exactly the files the file says, in its
/// order, and nothing else, or refuses its target as the file says.
#[test]
fn cleanings_remove_as_specified() {
    let conformance = load();
    assert!(
        conformance.clean.len() >= 20,
        "the clean cases are unexpectedly few"
    );
    let failures: Vec<_> = conformance
        .clean
        .iter()
        .flat_map(|case| {
            case.under
                .hosts()
                .into_iter()
                .filter_map(|host| run_clean_case(case, host))
        })
        .collect();
    conform(&failures);
}

/// The vocabulary of the runner itself: hexadecimal, paths, platforms.
#[test]
fn the_runner_reads_what_the_file_says() {
    assert_eq!(unhex("00ff10"), [0x00, 0xFF, 0x10]);
    assert_eq!(host_name(Some(Platform::MacOs)), "macos");
    assert_eq!(host_name(None), "other");
    let under = Under {
        platform: Some(PlatformName::Other),
        ..Under::default()
    };
    assert_eq!(under.hosts(), [None]);
    assert_eq!(Under::default().hosts(), [Some(Platform::MacOs), None]);
    assert_eq!(relative(Path::new("/a/t"), Path::new("/a/t/b/c")), "b/c");
}
