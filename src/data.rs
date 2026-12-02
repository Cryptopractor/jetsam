/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The canonical junk data compiled into the crate: the rule types, and the
 * tables that build.rs generates from data/extensions.toml and
 * data/filenames.toml.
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

//! The canonical junk data, compiled into the crate.
//!
//! The data lives in `data/extensions.toml` and `data/filenames.toml` at the
//! root of the repository, shared with the Python package `junk-cleaner`.
//! The build script validates it and turns it into static tables, so the
//! crate parses nothing at run time and allocates nothing to look a rule up.
//!
//! There are five kinds of [`Rule`]:
//!
//! - **extension** rules, matched case-insensitively (ASCII only) against
//!   the text after the last dot of a file's name;
//! - **file-name** rules, matched exactly and case-sensitively against the
//!   whole name of a regular file;
//! - **directory** rules, matched against the whole name of a directory: a
//!   safe directory rule, matched exactly and case-sensitively, makes the
//!   directory junk *as a whole* (it is removed with everything in it,
//!   because the system writes all of it), and an unsafe one, matched
//!   exactly or, where no rule names the directory exactly, without regard
//!   to ASCII case (a case-insensitive volume opens `.Trashes` for
//!   `.trashes`), stops any removal that meets the directory, but inside a
//!   junk directory, where everything is junk whatever its name (the
//!   owner's decision);
//! - **pattern** rules, matched case-sensitively against the whole name of
//!   a regular file, in which `*` stands for any run of characters,
//!   including none. A *companion* pattern (such as `._*`, the `AppleDouble`
//!   files of macOS) describes files that accompany another file, named by
//!   what the `*` matches: a companion is junk only when the file it
//!   accompanies is gone or is junk itself;
//! - **directory-pattern** rules, of the same form as patterns, matched
//!   without regard to ASCII case against the whole name of a directory
//!   that no directory rule names: every one is unsafe (the schema refuses
//!   a safe one), and stops any removal that meets a directory it matches
//!   (but inside a junk directory, as above), such as `.Trash-*` for the
//!   per-user trash folders of Linux desktops.
//!
//! A name is never matched against a rule of another form: a regular file
//! called `@eaDir` is not the junk directory `@eaDir`, and a directory
//! called `.DS_Store` is not the junk file `.DS_Store`. A symbolic link is
//! never junk, whatever its name.
//!
//! Every rule says whether a match is [`safe`](Rule::safe) to delete
//! automatically. A rule is safe only if deleting a match, while the
//! program that made it is not running, can neither destroy data that
//! exists nowhere else nor stop a program from working, and no widely used
//! program gives the same name to things that would fail that test. Rules
//! that are not safe are kept in the data, with the reason in their
//! [`note`](Rule::note), so that every classification can explain itself.
//!
//! Every unsafe rule for **files** also says whether it is
//! [`overridable`](Rule::overridable): whether the only risk of deleting a
//! file it matches is the loss of a temporary or backup copy, which a person
//! may decide not to need. The `unsafe` option of the libraries and the
//! programs ([`Options::allow_unsafe`](crate::Options::allow_unsafe)) deletes
//! such a file, when every unsafe rule that matches its name is overridable;
//! of the other unsafe files it deletes only those that a rule judges by
//! their age, sooner ([`Rule::overridable_after_hours`]: a `.tmp` after 2
//! days rather than 30, which [`Rule::junk_after_hours`] lets go without
//! it). No rule for folders is ever overridable.

use std::fmt;
use std::str::FromStr;

/// What kind of junk a rule describes.
///
/// The category describes the meaning that put the rule in the data, even
/// where that meaning is not the most common one (which is then the reason
/// the rule is not safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Category {
    /// Temporary and scratch files, and logs.
    Temp,
    /// Backup copies of other files.
    Backup,
    /// Caches, thumbnails and indexes that are rebuilt automatically.
    Cache,
    /// Lock and owner files that mark a file or resource as in use.
    Lock,
    /// Crash dumps and error reports.
    Crash,
    /// Housekeeping files of an operating system or its file manager.
    OsMetadata,
    /// Incomplete downloads.
    Download,
    /// Intermediate files of compilers and development tools.
    BuildArtifact,
}

impl Category {
    /// Every category, in the order of the documentation.
    pub const ALL: [Self; 8] = [
        Self::Temp,
        Self::Backup,
        Self::Cache,
        Self::Lock,
        Self::Crash,
        Self::OsMetadata,
        Self::Download,
        Self::BuildArtifact,
    ];

    /// The name of the category as written in the data files, such as
    /// `"os-metadata"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Temp => "temp",
            Self::Backup => "backup",
            Self::Cache => "cache",
            Self::Lock => "lock",
            Self::Crash => "crash",
            Self::OsMetadata => "os-metadata",
            Self::Download => "download",
            Self::BuildArtifact => "build-artifact",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A platform that a rule can name in `protected-on` (data schema 5): the
/// one on which the protection of a companion or a describer applies.
///
/// `.DS_Store` and `._NAME` are written and read by macOS alone, so they
/// keep their protection when jetsam runs on macOS, and are plain junk on
/// every other platform, where nothing reads them (the owner's decision 7
/// of 2nd December 2026), but for a `._NAME` that holds a resource fork with
/// content, which is kept (decision 14: see [`ForkCheck`]). `.AppleDouble`
/// and `@eaDir` name no platform:
/// Linux servers that serve Macs (Netatalk, Synology DSM) write and read
/// them, so they are protected everywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Platform {
    /// macOS, the only platform that reads `.DS_Store` and `._NAME`.
    MacOs,
}

impl Platform {
    /// The name of the platform as written in the data files: `"macos"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MacOs => "macos",
        }
    }

    /// The platform that jetsam runs on, if it is one that a rule can name:
    /// `Some(MacOs)` on macOS, and `None` everywhere else. Only the public
    /// functions ask it: every judgement takes the platform as an input of
    /// its own, so that the judgement of each platform is tested on every
    /// platform.
    #[must_use]
    pub fn current() -> Option<Self> {
        // One expression, so that each platform runs all of it.
        cfg!(target_os = "macos").then_some(Self::MacOs)
    }
}

/// A format in which a companion is read, where the protection of its rule
/// does not apply (`fork-check`, data schema 5; the owner's decision 14 of
/// 2nd December 2026).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ForkCheck {
    /// `AppleDouble` (Apple's `AppleSingle` and `AppleDouble` formats, RFC
    /// 1740 for version 1): a `._NAME` is kept if it holds a resource fork
    /// with content, which Samba's `vfs_fruit` keeps there for the files of a
    /// Linux server that serves Macs.
    AppleDouble,
}

impl ForkCheck {
    /// The name of the format as written in the data files:
    /// `"appledouble"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AppleDouble => "appledouble",
        }
    }
}

impl fmt::Display for ForkCheck {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The error returned when parsing a [`Category`] from an unknown name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownCategory(
    /// The name that is not a category.
    pub String,
);

impl fmt::Display for UnknownCategory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "unknown category {:?}", self.0)
    }
}

impl std::error::Error for UnknownCategory {}

impl FromStr for Category {
    type Err = UnknownCategory;

    /// Parses the name of a category as written in the data files.
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        // Eight candidates: a linear search is as fast as anything cleverer.
        Self::ALL
            .into_iter()
            .find(|category| category.as_str() == name)
            .ok_or_else(|| UnknownCategory(name.to_owned()))
    }
}

/// Which part of a name a rule matches, and what it may match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum RuleKind {
    /// The text after the last dot of a regular file's name, compared
    /// case-insensitively.
    Extension,
    /// The whole name of a regular file, compared exactly.
    Filename,
    /// The whole name of a directory, compared exactly, and for a rule that
    /// is not safe also without regard to ASCII case where no rule names
    /// the directory exactly.
    Directory,
    /// The whole name of a regular file, compared with a pattern in which
    /// `*` stands for any run of characters.
    Pattern,
    /// The whole name of a directory, compared without regard to ASCII case
    /// with a pattern in which `*` stands for any run of characters. Every
    /// such rule is unsafe.
    DirectoryPattern,
}

impl RuleKind {
    /// The name of the kind, as used in the conformance tests and in
    /// explanations: `"extension"`, `"filename"`, `"directory"`,
    /// `"pattern"` or `"directory-pattern"` (the name of its table in the
    /// data, `[[directory-pattern]]`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Extension => "extension",
            Self::Filename => "filename",
            Self::Directory => "directory",
            Self::Pattern => "pattern",
            Self::DirectoryPattern => "directory-pattern",
        }
    }
}

impl fmt::Display for RuleKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One rule of the canonical data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each flag is a key of the data files, read and documented on its own; an enum of states would only hide which keys a rule carries"
)]
pub struct Rule {
    /// Which part of a name the rule matches.
    pub kind: RuleKind,
    /// The extension (lower case, without its dot), the exact file or
    /// directory name, or the pattern.
    pub key: &'static str,
    /// What kind of junk the rule describes.
    pub category: Category,
    /// Whether a match may be deleted automatically.
    pub safe: bool,
    /// Whether the rule is a companion pattern: its `*` matches the name of
    /// the file that a matching file accompanies (always `false` for rules
    /// that are not patterns).
    pub companion: bool,
    /// Whether the rule names a describer: a file or directory that holds
    /// metadata about the other entries of its folder (the `.DS_Store` of
    /// the Finder), and so is junk only once every other entry of its folder
    /// is gone or junk (always `false` for extensions and patterns).
    pub describer: bool,
    /// Whether the `unsafe` option
    /// ([`Options::allow_unsafe`](crate::Options::allow_unsafe)) may treat a
    /// file this rule matches as junk: whether the only risk of deleting it
    /// is the loss of a temporary or backup copy (unsaved edits kept for
    /// recovery, an earlier version, a staged copy), which a person may
    /// decide not to need. Only an unsafe rule for files can be overridable
    /// (an extension, an exact file name or a pattern, each reviewed and
    /// marked in the data); a safe rule and every rule for folders never are.
    /// A name matched by several unsafe rules counts as junk with the option
    /// only if every one of them lets it go: is overridable, or judges the
    /// file by its age and finds it old enough.
    pub overridable: bool,
    /// The one platform on which the protection of a companion or a
    /// describer applies, if the rule names one (`protected-on`): on every
    /// other platform a name the rule matches is plain junk, whatever lies
    /// beside it, unless the rule also reads the file
    /// ([`fork_check`](Self::fork_check)). `Some(Platform::MacOs)` for
    /// `.DS_Store` and `._*` alone;
    /// `None` for every other rule, `.AppleDouble` and `@eaDir` included,
    /// whose protection applies everywhere.
    pub protected_on: Option<Platform>,
    /// The age in hours after which a file this rule matches is junk
    /// without the `unsafe` option (`junk-after-hours`), for an unsafe rule
    /// that is not overridable: the extension `tmp` alone, 720 hours (30
    /// days), by the owner's decision 9 of 2nd December 2026. A file's age
    /// is the time since its last modification (the owner's decision 15:
    /// a copy keeps that time; never its access time), and only where
    /// Windows' list of files to rename or delete at the next restart
    /// cannot be read, the time since the newest of its modification,
    /// change and creation times; a timestamp in the future, or none known
    /// (on Windows, one at or before 1st January 1601), makes it young.
    /// Only the functions that look at a file on disk can judge an age: to
    /// the judgement of a name alone, such a file is unsafe.
    pub junk_after_hours: Option<u64>,
    /// The age in hours after which a file this rule matches is junk with
    /// the `unsafe` option (`overridable-after-hours`): 48 hours (2 days)
    /// for `tmp`, and smaller than [`junk_after_hours`](Rule::junk_after_hours)
    /// where both are given.
    pub overridable_after_hours: Option<u64>,
    /// How a companion that this rule names is read where the protection of
    /// [`protected_on`](Rule::protected_on) does not apply (`fork-check`):
    /// `Some(ForkCheck::AppleDouble)` for `._*` alone. Off macOS a `._NAME`
    /// beside a file that stays is then kept unless reading it shows, with
    /// certainty, that it holds no resource fork with content (the owner's
    /// decision 14 of 2nd December 2026: Samba's `vfs_fruit` keeps the
    /// resource forks of a Linux server's files in `._NAME` files). A name
    /// alone cannot be read: to the judgement of a name, such a file is a
    /// companion on every platform.
    pub fork_check: Option<ForkCheck>,
    /// Why the rule exists and, for a rule that is not safe, why not.
    pub note: Option<&'static str>,
}

impl fmt::Display for Rule {
    /// Describes the rule briefly, such as `extension "tmp"`,
    /// `file name ".DS_Store"`, `directory name "@eaDir"` or
    /// `directory pattern ".Trash-*"`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            RuleKind::Extension => "extension",
            RuleKind::Filename => "file name",
            RuleKind::Directory => "directory name",
            RuleKind::Pattern => "pattern",
            RuleKind::DirectoryPattern => "directory pattern",
        };
        write!(formatter, "{kind} {:?}", self.key)
    }
}

/// The tables generated by the build script from the data files.
mod generated {
    use super::{Category, ForkCheck, Platform, Rule, RuleKind};

    include!(concat!(env!("OUT_DIR"), "/junk_data.rs"));
}

/// Every extension rule, sorted bytewise by extension.
#[must_use]
pub fn extensions() -> &'static [Rule] {
    &generated::EXTENSIONS
}

/// Every exact file-name rule, sorted bytewise by name.
#[must_use]
pub fn filenames() -> &'static [Rule] {
    &generated::FILENAMES
}

/// Every exact directory-name rule, sorted bytewise by name.
#[must_use]
pub fn directories() -> &'static [Rule] {
    &generated::DIRECTORIES
}

/// Every pattern rule, in the order of the data file. When two patterns
/// match a name, the order decides which is reported (see
/// [`classify_name`](crate::classify_name)).
#[must_use]
pub fn patterns() -> &'static [Rule] {
    &generated::PATTERNS
}

/// Every directory-pattern rule, in the order of the data file. Every one
/// is unsafe; when two match a folder name, the order decides which is
/// reported (see [`classify_directory_name`](crate::classify_directory_name)).
///
/// ```
/// let trash = jetsam::data::directory_patterns()
///     .iter()
///     .find(|rule| rule.key == ".Trash-*")
///     .expect("the per-user trash folders of Linux desktops are listed");
/// assert!(!trash.safe);
/// ```
#[must_use]
pub fn directory_patterns() -> &'static [Rule] {
    &generated::DIRECTORY_PATTERNS
}

/// Looks up the rule for an extension, given without its dot. The lookup is
/// case-insensitive for ASCII letters, and finds nothing for an extension
/// with any other character outside the data's alphabet.
///
/// ```
/// let rule = jetsam::data::find_extension("TMP").expect("tmp is listed");
/// assert_eq!(rule.key, "tmp");
/// assert!(jetsam::data::find_extension("rs").is_none());
/// ```
#[must_use]
pub fn find_extension(ext: &str) -> Option<&'static Rule> {
    find_extension_bytes(ext.as_bytes())
}

/// Looks up the rule for an extension given as the bytes of a name, as
/// [`find_extension`] does, without allocating.
pub(crate) fn find_extension_bytes(ext: &[u8]) -> Option<&'static Rule> {
    // No listed extension is empty or longer than the longest in the table,
    // and that bound lets the lower-case copy live in a fixed stack buffer.
    if ext.is_empty() || ext.len() > generated::LONGEST_EXTENSION {
        return None;
    }
    let mut buffer = [0_u8; generated::LONGEST_EXTENSION];
    let lowered = &mut buffer[..ext.len()];
    // ASCII folding only: a byte outside A-Z is copied unchanged, so a
    // non-ASCII look-alike (the Kelvin sign for "k") can never match.
    for (target, source) in lowered.iter_mut().zip(ext) {
        *target = source.to_ascii_lowercase();
    }
    let lowered: &[u8] = lowered;
    // The table is sorted bytewise by build.rs, which binary search needs.
    generated::EXTENSIONS
        .binary_search_by(|rule| rule.key.as_bytes().cmp(lowered))
        .ok()
        .map(|index| &generated::EXTENSIONS[index])
}

/// Looks up the rule for an exact, case-sensitive file name.
///
/// ```
/// assert!(jetsam::data::find_filename(".DS_Store").is_some());
/// assert!(jetsam::data::find_filename(".ds_store").is_none());
/// ```
#[must_use]
pub fn find_filename(name: &str) -> Option<&'static Rule> {
    find_filename_bytes(name.as_bytes())
}

/// Looks up the rule for an exact file name given as bytes.
pub(crate) fn find_filename_bytes(name: &[u8]) -> Option<&'static Rule> {
    find_exact(&generated::FILENAMES, name)
}

/// Looks up the rule for an exact, case-sensitive directory name.
///
/// This is the exact look-up alone: how a folder name is decided, unsafe
/// rules in any ASCII case and directory patterns included, is
/// [`classify_directory_name`](crate::classify_directory_name).
///
/// ```
/// let rule = jetsam::data::find_directory("@eaDir").expect("listed");
/// assert!(rule.safe);
/// assert!(jetsam::data::find_directory("@eadir").is_none());
/// assert!(jetsam::data::find_directory(".trashes").is_none());
/// ```
#[must_use]
pub fn find_directory(name: &str) -> Option<&'static Rule> {
    find_directory_bytes(name.as_bytes())
}

/// Looks up the rule for an exact directory name given as bytes.
pub(crate) fn find_directory_bytes(name: &[u8]) -> Option<&'static Rule> {
    find_exact(&generated::DIRECTORIES, name)
}

/// Looks up the unsafe directory rule whose name equals `name` without
/// regard to ASCII case (`.Trashes` for `.trashes` or `.TRASHES`), as the
/// bytes the operating system stores; of two unsafe rules whose names are
/// equal so (`$Recycle.Bin` and `$RECYCLE.BIN`), the first in the data
/// file. Safe directory rules are never found this way: they match their
/// exact name alone.
///
/// A binary search of the index that the build script sorts by the names
/// folded to ASCII lower case, comparing byte by byte as it folds, so that
/// nothing is copied or allocated; only the letters `A` to `Z` fold, so a
/// look-alike outside ASCII (`.Traſhes`, with a long s) never matches.
pub(crate) fn find_unsafe_directory_folded(name: &[u8]) -> Option<&'static Rule> {
    generated::FOLDED_UNSAFE_DIRECTORIES
        .binary_search_by(|rule| {
            // Both sides folded as they are compared: the order is that of
            // the folded names, in which the build script sorted the index.
            rule.key
                .bytes()
                .map(|byte| byte.to_ascii_lowercase())
                .cmp(name.iter().map(u8::to_ascii_lowercase))
        })
        .ok()
        .map(|index| generated::FOLDED_UNSAFE_DIRECTORIES[index])
}

/// Binary search of a table of exact names (sorted bytewise by build.rs).
fn find_exact(table: &'static [Rule], name: &[u8]) -> Option<&'static Rule> {
    table
        .binary_search_by(|rule| rule.key.as_bytes().cmp(name))
        .ok()
        .map(|index| &table[index])
}

#[cfg(test)]
mod tests {
    //! Tests of the rule types and of the generated tables.

    use super::*;

    /// Every category survives a round trip through its name, and the names
    /// are those of the data files.
    #[test]
    fn categories_round_trip() {
        for category in Category::ALL {
            assert_eq!(category.as_str().parse::<Category>(), Ok(category));
            assert_eq!(category.to_string(), category.as_str());
        }
        let names: Vec<_> = Category::ALL
            .iter()
            .map(|category| category.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "temp",
                "backup",
                "cache",
                "lock",
                "crash",
                "os-metadata",
                "download",
                "build-artifact"
            ]
        );
    }

    /// An unknown category name is an error that names it.
    #[test]
    fn unknown_categories_are_errors() {
        let failure = "junk".parse::<Category>().expect_err("not a category");
        assert_eq!(failure, UnknownCategory("junk".to_owned()));
        assert_eq!(failure.to_string(), "unknown category \"junk\"");
        assert!(std::error::Error::source(&failure).is_none());
    }

    /// Rule kinds print as the conformance tests name them.
    #[test]
    fn rule_kinds_have_names() {
        let names: Vec<_> = [
            RuleKind::Extension,
            RuleKind::Filename,
            RuleKind::Directory,
            RuleKind::Pattern,
            RuleKind::DirectoryPattern,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            names,
            [
                "extension",
                "filename",
                "directory",
                "pattern",
                "directory-pattern"
            ]
        );
    }

    /// Rules describe themselves by kind and key.
    #[test]
    fn rules_describe_themselves() {
        let rule = find_extension("tmp").expect("tmp is listed");
        assert_eq!(rule.to_string(), "extension \"tmp\"");
        let rule = find_filename(".DS_Store").expect(".DS_Store is listed");
        assert_eq!(rule.to_string(), "file name \".DS_Store\"");
        let rule = find_directory("@eaDir").expect("@eaDir is listed");
        assert_eq!(rule.to_string(), "directory name \"@eaDir\"");
        let rule = patterns().first().expect("there are patterns");
        assert_eq!(rule.to_string(), format!("pattern {:?}", rule.key));
        let rule = directory_patterns()
            .first()
            .expect("there are directory patterns");
        assert_eq!(
            rule.to_string(),
            format!("directory pattern {:?}", rule.key)
        );
    }

    /// The tables are sorted (binary search depends on it), unique, and each
    /// holds only its own kind of rule; only patterns may be companions.
    #[test]
    fn tables_are_sorted_and_consistent() {
        for (table, kind) in [
            (extensions(), RuleKind::Extension),
            (filenames(), RuleKind::Filename),
            (directories(), RuleKind::Directory),
        ] {
            assert_ne!(table.len(), 0, "the {kind} table is empty");
            assert!(
                table
                    .windows(2)
                    .all(|pair| pair[0].key.as_bytes() < pair[1].key.as_bytes()),
                "{kind} table is not strictly sorted"
            );
            assert!(
                table
                    .iter()
                    .all(|rule| rule.kind == kind && !rule.companion)
            );
        }
        assert!(patterns().iter().all(|rule| rule.kind == RuleKind::Pattern));
        // Directory patterns are of their own kind, never safe, and carry
        // neither flag.
        assert_ne!(directory_patterns().len(), 0);
        assert!(directory_patterns().iter().all(|rule| {
            rule.kind == RuleKind::DirectoryPattern
                && !rule.safe
                && !rule.companion
                && !rule.describer
        }));
        // Only an unsafe rule for files can be overridable: never a safe
        // rule, and never a rule for folders.
        for rule in extensions()
            .iter()
            .chain(filenames())
            .chain(directories())
            .chain(patterns())
            .chain(directory_patterns())
        {
            let file_rule = matches!(
                rule.kind,
                RuleKind::Extension | RuleKind::Filename | RuleKind::Pattern
            );
            assert!(
                !rule.overridable || (file_rule && !rule.safe),
                "{rule} is overridable"
            );
        }
        // Every rule that is not safe says why.
        for rule in extensions()
            .iter()
            .chain(filenames())
            .chain(directories())
            .chain(patterns())
            .chain(directory_patterns())
        {
            assert!(
                rule.safe || rule.note.is_some(),
                "{rule} is unsafe without a note"
            );
        }
    }

    /// Extension lookup ignores ASCII case and finds every listed rule.
    #[test]
    fn extension_lookup_ignores_ascii_case() {
        for rule in extensions() {
            assert_eq!(find_extension(rule.key), Some(rule));
            assert_eq!(find_extension(&rule.key.to_ascii_uppercase()), Some(rule));
        }
        assert_eq!(find_extension("TmP").map(|rule| rule.key), Some("tmp"));
    }

    /// Extension lookup finds nothing for the empty string, for strings
    /// longer than any listed extension, for unlisted extensions and for
    /// non-ASCII look-alikes (the Kelvin sign is not the letter k).
    #[test]
    fn extension_lookup_rejects_non_matches() {
        assert_eq!(find_extension(""), None);
        assert_eq!(
            find_extension(&"x".repeat(generated::LONGEST_EXTENSION + 1)),
            None
        );
        assert_eq!(find_extension("rs"), None);
        assert_eq!(find_extension(".tmp"), None);
        assert_eq!(find_extension("loc\u{212A}"), None);
    }

    /// File-name and directory-name lookups are exact and case-sensitive,
    /// and never cross from one form to the other.
    #[test]
    fn exact_lookups_are_exact() {
        for rule in filenames() {
            assert_eq!(find_filename(rule.key), Some(rule));
        }
        for rule in directories() {
            assert_eq!(find_directory(rule.key), Some(rule));
        }
        assert_eq!(find_filename(".DS_STORE"), None);
        assert_eq!(find_filename("x.DS_Store"), None);
        assert_eq!(find_filename(""), None);
        assert_eq!(find_filename("@eaDir"), None);
        assert_eq!(find_directory(".DS_Store"), None);
        assert_eq!(find_directory(".appledouble"), None);
        assert_eq!(find_directory(".trashes"), None);
    }

    /// The look-up without regard to ASCII case finds every unsafe
    /// directory rule under every ASCII spelling, the first in the data of
    /// two that fold alike, and never a safe rule nor a look-alike outside
    /// ASCII; its index holds every unsafe name but the later of such a
    /// pair, sorted by the folded names, which its binary search needs.
    #[test]
    fn unsafe_directories_are_found_in_any_ascii_case() {
        for rule in directories().iter().filter(|rule| !rule.safe) {
            for spelling in [
                rule.key.to_owned(),
                rule.key.to_ascii_lowercase(),
                rule.key.to_ascii_uppercase(),
            ] {
                let found = find_unsafe_directory_folded(spelling.as_bytes())
                    .expect("every unsafe directory is found in any case");
                assert!(found.key.eq_ignore_ascii_case(&spelling), "{spelling}");
                assert!(!found.safe);
            }
        }
        // The first of the two in the data file, for any third spelling,
        // and even for the exact name of the second.
        for spelling in ["$recycle.bin", "$RECYCLE.BIN", "$Recycle.Bin"] {
            assert_eq!(
                find_unsafe_directory_folded(spelling.as_bytes()).map(|rule| rule.key),
                Some("$Recycle.Bin"),
                "{spelling}"
            );
        }
        for name in [
            "@eadir",
            "@EADIR",
            ".appledouble",
            "__PYCACHE__",
            ".Tra\u{17f}hes",
            "",
        ] {
            assert_eq!(
                find_unsafe_directory_folded(name.as_bytes()),
                None,
                "{name}"
            );
        }
        let index = &generated::FOLDED_UNSAFE_DIRECTORIES;
        let unsafe_rules = directories().iter().filter(|rule| !rule.safe).count();
        // $RECYCLE.BIN is the one unsafe name that folds like an earlier one.
        assert_eq!(index.len(), unsafe_rules - 1);
        assert!(index.iter().all(|rule| !rule.safe));
        assert!(
            index.windows(2).all(|pair| {
                pair[0].key.to_ascii_lowercase() < pair[1].key.to_ascii_lowercase()
            })
        );
    }

    /// The canonical decisions that the whole design rests on hold.
    #[test]
    fn canonical_decisions_hold() {
        // "tmp" can be the only copy of a document after a crash; "temp"
        // has never been shown to be.
        assert!(!find_extension("tmp").expect("listed").safe);
        assert!(find_extension("temp").expect("listed").safe);
        assert!(!find_extension("lock").expect("listed").safe);
        assert!(!find_extension("db-wal").expect("listed").safe);
        assert!(find_filename(".DS_Store").expect("listed").safe);
        assert!(find_filename(".DS_Store").expect("listed").describer);
        assert!(find_directory(".AppleDouble").expect("listed").describer);
        assert!(find_directory("@eaDir").expect("listed").describer);
        assert!(!find_filename("Thumbs.db").expect("listed").describer);
        assert!(find_filename("Thumbs.db").expect("listed").safe);
        assert!(find_filename(".directory").expect("listed").safe);
        assert!(find_directory(".AppleDouble").expect("listed").safe);
        assert!(find_directory("@eaDir").expect("listed").safe);
        assert!(!find_directory(".fseventsd").expect("listed").safe);
        assert!(!find_directory(".Trashes").expect("listed").safe);
        // No rule of its own for ".trash": it is refused as ".Trash" (the
        // owner's decision of 2nd December 2026).
        assert!(find_directory(".trash").is_none());
        assert!(!find_directory(".Trash").expect("listed").safe);
        let companion = patterns()
            .iter()
            .find(|rule| rule.key == "._*")
            .expect("the AppleDouble pattern is listed");
        assert!(companion.safe && companion.companion);
    }

    /// Only `.DS_Store` and `._*` name a platform, macOS; the folder
    /// describers are protected everywhere; the platform is named as the
    /// data names it, and is macOS where this test runs on macOS.
    #[test]
    fn only_the_macos_metadata_is_protected_on_macos_alone() {
        let named: Vec<String> = extensions()
            .iter()
            .chain(filenames())
            .chain(directories())
            .chain(patterns())
            .chain(directory_patterns())
            .filter(|rule| rule.protected_on.is_some())
            .map(|rule| format!("{rule} {}", rule.protected_on.map_or("", Platform::as_str)))
            .collect();
        assert_eq!(
            named,
            ["file name \".DS_Store\" macos", "pattern \"._*\" macos"]
        );
        for name in [".AppleDouble", "@eaDir"] {
            assert_eq!(find_directory(name).expect("listed").protected_on, None);
        }
        assert_eq!(Platform::MacOs.to_string(), "macos");
        // The companion of macOS is read off macOS (decision 14), and no
        // other rule is.
        let read: Vec<_> = patterns()
            .iter()
            .chain(filenames())
            .chain(extensions())
            .chain(directories())
            .chain(directory_patterns())
            .filter(|rule| rule.fork_check.is_some())
            .map(|rule| (rule.key, rule.fork_check.map(ForkCheck::as_str)))
            .collect();
        assert_eq!(read, [("._*", Some("appledouble"))]);
        assert_eq!(ForkCheck::AppleDouble.to_string(), "appledouble");
        #[cfg(target_os = "macos")]
        assert_eq!(Platform::current(), Some(Platform::MacOs));
        #[cfg(not(target_os = "macos"))]
        assert_eq!(Platform::current(), None);
    }

    /// The overridable rules are the 34 of the review that the owner
    /// approved on 2nd December 2026 (decision 8) and the three partial
    /// downloads of torrent clients of decision 13 (`*.!ut`, `*.!bt` and
    /// `*.bc!`, no longer safe), 37 in all, and nothing else; `tmp` alone
    /// is judged by age (decision 9), 720 hours and 48.
    #[test]
    fn the_approved_overridable_rules_hold() {
        let overridable: Vec<String> = extensions()
            .iter()
            .chain(filenames())
            .chain(directories())
            .chain(patterns())
            .chain(directory_patterns())
            .filter(|rule| rule.overridable)
            .map(ToString::to_string)
            .collect();
        let mut expected: Vec<String> = [
            "bak",
            "old",
            "umb",
            "sik",
            "swo",
            "swn",
            "kate-swp",
            "autosave",
            "orig",
            "rpmsave",
            "pacsave",
            "dpkg-old",
            "rpmnew",
            "pacnew",
            "dpkg-dist",
            "blend1",
            "vbox-prev",
        ]
        .iter()
        .map(|key| format!("extension {key:?}"))
        .chain(
            [
                ".swp", ".swo", ".swn", ".swm", ".swl", ".swk", ".swh", ".swj", ".swi",
            ]
            .iter()
            .map(|key| format!("file name {key:?}")),
        )
        .chain(
            [
                ".*.swp",
                "*.swo",
                "*.!qB",
                "*.!ut",
                "*.!bt",
                "*.bc!",
                ".goutputstream-*",
                "*.*~",
                "#*#",
                "*___jb_tmp___",
                "*___jb_old___",
            ]
            .iter()
            .map(|key| format!("pattern {key:?}")),
        )
        .collect();
        let mut overridable = overridable;
        overridable.sort();
        expected.sort();
        assert_eq!(expected.len(), 37);
        assert_eq!(overridable, expected);
        // Decision 13: the partial downloads of uTorrent, BitTorrent and
        // BitComet are kept by default, as those of qBittorrent are.
        let torrents: Vec<_> = patterns()
            .iter()
            .filter(|rule| ["*.!qB", "*.!ut", "*.!bt", "*.bc!"].contains(&rule.key))
            .map(|rule| (rule.key, rule.safe, rule.overridable))
            .collect();
        assert_eq!(
            torrents,
            [
                ("*.!ut", false, true),
                ("*.!qB", false, true),
                ("*.!bt", false, true),
                ("*.bc!", false, true),
            ]
        );
        // *.swp is not overridable (SOLIDWORKS macros), so a Vim swap of a
        // named file, which it matches too, stays refused.
        let swp = patterns()
            .iter()
            .find(|rule| rule.key == "*.swp")
            .expect("listed");
        assert!(!swp.overridable);
        assert!(!find_extension("log").expect("listed").overridable);
        let tmp = find_extension("tmp").expect("listed");
        assert!(!tmp.overridable && !tmp.safe);
        assert_eq!(
            (tmp.junk_after_hours, tmp.overridable_after_hours),
            (Some(720), Some(48))
        );
        let aged: Vec<_> = extensions()
            .iter()
            .chain(filenames())
            .chain(directories())
            .chain(patterns())
            .chain(directory_patterns())
            .filter(|rule| {
                rule.junk_after_hours.is_some() || rule.overridable_after_hours.is_some()
            })
            .map(|rule| rule.key)
            .collect();
        assert_eq!(aged, ["tmp"]);
    }
}
