/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * Parsing and validation of the canonical data files in the folder data/,
 * and the generation of the Rust tables compiled into the crate. This file is
 * compiled twice: by build.rs, which turns the data into code, and by the
 * unit tests of the library, which exercise every rule of the schema.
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

//! Parsing and validation of the canonical data files, and code generation.
//!
//! The schema is deliberately strict and fails closed: every key is
//! required unless stated otherwise, unknown keys are errors, `safe` has no
//! default, and an entry marked `safe = false` must say why in its `note`.
//! The Python package enforces the same rules in `junk_cleaner._data`, and
//! the two implementations are kept in step by the shared conformance tests.
//!
//! # Schema, version 5
//!
//! Both data files start with a `[meta]` table holding `schema = 5` and a
//! `kind` naming the file (`"extensions"` or `"filenames"`), so that a file
//! of one kind can never be read as the other, and a file written for
//! another version of the schema is refused rather than misread.
//!
//! `data/extensions.toml` holds `[[entry]]` tables with these keys:
//!
//! | Key        | Type    | Rule                                                      |
//! |------------|---------|-----------------------------------------------------------|
//! | `ext`      | string  | 1 to 32 characters from `a-z`, `0-9`, `-` and `_`, starting with a letter or digit |
//! | `category` | string  | one of [`CATEGORIES`]                                     |
//! | `safe`     | boolean | required                                                  |
//! | `overridable` | boolean | required when `safe = false`, refused when `safe = true` |
//! | `note`     | string  | optional when `safe = true`, required when `safe = false` |
//!
//! `data/filenames.toml` holds four kinds of table:
//!
//! - `[[entry]]`, keyed by `name`: an exact, case-sensitive name of a
//!   **regular file**;
//! - `[[directory]]`, keyed by `name`: an exact name of a **directory** (a
//!   junk directory is removed whole, whatever it holds; a directory that
//!   is not safe stops any removal that meets it). A safe one is compared
//!   case-sensitively; an unsafe one also without regard to ASCII case,
//!   where no exact rule names the folder, because a case-insensitive
//!   volume opens `.Trashes` when asked for `.trashes`;
//! - `[[pattern]]`, keyed by `glob`: a case-sensitive pattern for names of
//!   regular files, in which `*` stands for any run of characters,
//!   including none. A pattern also carries the required boolean
//!   `companion`: a companion pattern has the form `PREFIX*`, and the text
//!   that `*` matches is the name of the file that the companion
//!   accompanies (the `AppleDouble` files `._NAME` of macOS are the
//!   example), which decides whether the companion is junk;
//! - `[[directory-pattern]]`, keyed by `glob`: a pattern for names of
//!   **directories**, of the same form as a `[[pattern]]`, compared without
//!   regard to ASCII case, with the keys `glob`, `category`, `safe` and
//!   `note`. It must be unsafe (`safe = false`, and so with a `note`): a
//!   safe one would remove every folder it matches whole, by pattern, which
//!   is a separate decision for the project owner, so the schema refuses
//!   it. It serves names that no list can hold, such as the per-user
//!   trash folders `.Trash-<user number>` of Linux desktops.
//!
//! An `[[entry]]` and a `[[directory]]` also carry the required boolean
//! `describer`: a describer holds metadata about the other entries of its
//! folder (the `.DS_Store` of the Finder, the `.AppleDouble` folder of
//! Netatalk), so it is junk only once every other entry of its folder is
//! gone or junk. The other keys of every table are as for extensions.
//!
//! Every unsafe **file** rule (an `[[entry]]` of either file, or a
//! `[[pattern]]`) carries the required boolean `overridable`, added in
//! schema 5: `true` when deleting a file the rule matches risks only the
//! loss of a temporary or backup copy (unsaved edits kept for recovery, an
//! earlier version, a staged copy), which a person may decide not to need,
//! so that the `unsafe` option of the libraries and the programs may delete
//! it; `false` when deleting such a file could destroy content that merely
//! shares the name, live state, a lock, a log or a crash record, or anything
//! a system needs. It is required there, so that no rule is left undecided
//! by default, and refused on a safe rule (which is junk without it) and on
//! every folder rule (`[[directory]]`, `[[directory-pattern]]`): the
//! `unsafe` option never removes a folder.
//!
//! An unsafe file rule that is not overridable may also carry
//! `junk-after-hours` and `overridable-after-hours`, added in schema 5 too
//! (the owner's decision 9 of 2nd December 2026): positive whole numbers of
//! hours, after which a file the rule matches is junk without the `unsafe`
//! option, or with it; when both are given, `overridable-after-hours` must
//! be the smaller. A file's age is the time since its last modification
//! (the owner's decision 15 of 2nd December 2026), and only where Windows'
//! list of reboot operations cannot be read, the time since the newest of
//! its modification, change and creation times. They are refused on a safe
//! rule, on an overridable rule and on every folder rule. They are set on
//! the extension `tmp` alone (720 and 48).
//!
//! A companion rule that names `protected-on` may also carry `fork-check`,
//! added in schema 5 too (the owner's decision 14 of 2nd December 2026),
//! whose one value is `"appledouble"`: where the platform's protection does
//! not apply, a companion beside a file that stays is still kept if reading
//! it as an `AppleDouble` file finds a resource fork with content (Samba's
//! `vfs_fruit` keeps the resource forks of a Linux server's files in such
//! `._NAME` files). It is refused on every other rule, and so is any other
//! value.
//!
//! A companion or a describer rule may also carry `protected-on`, added in
//! schema 5 too, whose one value is `"macos"`: the rule's protection (a
//! companion kept while its file stays, a describer kept while anything it
//! may describe stays) applies only when jetsam runs on that platform, and
//! on every other platform a name the rule matches is plain junk (the
//! owner's decision 7 of 2nd December 2026, for `.DS_Store` and `._*`,
//! which only macOS reads), unless the rule also names `fork-check`. It is
//! refused on every other rule, and so is any other value.
//!
//! Beyond each table, these rules bind the data as a whole:
//!
//! - a companion pattern and a describer must be safe (an unsafe one is
//!   never junk, so the flag could only mislead);
//! - a safe exact file name may not be matched by an unsafe pattern or an
//!   unsafe extension: an exact name decides alone, so such a pair would
//!   silently make junk of a name that another rule calls unsafe;
//! - a safe exact directory name (junk or describer) may not equal an
//!   unsafe one without regard to ASCII case, nor be matched by an unsafe
//!   directory pattern without regard to ASCII case: unsafe folder rules
//!   match in any ASCII case and an exact name decides alone, so such a
//!   pair would make junk of one spelling of a folder that is unsafe in
//!   every other.
//!
//! # Version history
//!
//! - **1** (jetsam 0.1.0): extensions, exact file names and patterns.
//! - **2** (jetsam 0.2.0): adds `[[directory]]` tables and the required
//!   `companion` key of patterns.
//! - **3** (jetsam 0.3.0): adds the required `describer` key of exact file
//!   names and directory names, and the checks across tables.
//! - **4** (jetsam 0.3.1): adds `[[directory-pattern]]` tables, patterns
//!   for the names of folders that are never safe; unsafe directory rules
//!   match without regard to ASCII case, and the checks across tables
//!   refuse a safe directory name that an unsafe directory rule so
//!   matches.
//! - **5** (jetsam 0.4.0): adds the key `overridable`, required on every
//!   unsafe file rule and refused on every other rule, which says whether
//!   the `unsafe` option may delete what the rule matches; and the key
//!   `protected-on`, allowed on companion and describer rules alone, which
//!   limits their protection to one platform; and the keys
//!   `junk-after-hours` and `overridable-after-hours`, which judge the
//!   files of an unsafe rule by their age.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::Deserialize;

use crate::matching::{extension, glob_matches, glob_matches_ignoring_ascii_case};

/// The only schema version this code understands (jetsam 0.1.0, 0.2.0,
/// 0.3.0 and 0.3.1 wrote 1, 2, 3 and 4; all are refused, as is any later
/// version, whose keys this code cannot know).
pub(crate) const SCHEMA_VERSION: i64 = 5;

/// The categories an entry may name, in the order of the documentation.
pub(crate) const CATEGORIES: [&str; 8] = [
    "temp",
    "backup",
    "cache",
    "lock",
    "crash",
    "os-metadata",
    "download",
    "build-artifact",
];

/// The longest extension accepted, in bytes.
pub(crate) const MAX_EXTENSION_LEN: usize = 32;

/// The longest file name, directory name or pattern accepted, in bytes (the
/// usual limit of a name on the file systems in common use).
pub(crate) const MAX_NAME_LEN: usize = 255;

/// The longest note accepted, in characters.
pub(crate) const MAX_NOTE_LEN: usize = 300;

/// The fewest literal (non-`*`) characters a pattern must hold, so that no
/// pattern can be broad enough to match almost every name.
pub(crate) const MIN_PATTERN_LITERALS: usize = 2;

/// The refusal of an unsafe file rule that does not say whether it is
/// overridable (the same words as the Python package's).
pub(crate) const OVERRIDABLE_MISSING: &str = "an unsafe file rule must say whether the unsafe option may delete what it matches: overridable = true or false, with no default";

/// The refusal of a safe rule that says whether it is overridable (the same
/// words as the Python package's).
pub(crate) const OVERRIDABLE_ON_SAFE: &str = "overridable belongs to unsafe file rules only: a safe rule is junk without it, so drop the key";

/// The refusal of a folder rule that says whether it is overridable (the
/// same words as the Python package's).
pub(crate) const OVERRIDABLE_ON_FOLDER: &str =
    "a folder rule is never overridable: the unsafe option never removes a folder, so drop the key";

/// The platforms that `protected-on` may name, as written in the data: the
/// one value of schema 5 is `"macos"` (the owner's decision 7 of 2nd
/// December 2026).
pub(crate) const PLATFORMS: [&str; 1] = ["macos"];

/// The refusal of `protected-on` on a rule that is neither a companion nor
/// a describer (the same words as the Python package's).
pub(crate) const PROTECTED_ON_MISPLACED: &str = "protected-on belongs to companion and describer rules only: it limits their protection to one platform, and this rule has none";

/// The two keys that judge a file by its age (schema 5), in the order in
/// which they are checked.
pub(crate) const AGE_KEYS: [&str; 2] = ["junk-after-hours", "overridable-after-hours"];

/// The formats that `fork-check` may name (schema 5): `"appledouble"` alone
/// (the owner's decision 14 of 2nd December 2026).
pub(crate) const FORK_FORMATS: [&str; 1] = ["appledouble"];

/// The refusal of `fork-check` on a rule that is not a companion naming
/// `protected-on` (the same words as the Python package's).
pub(crate) const FORK_CHECK_MISPLACED: &str = "fork-check belongs to a companion rule that names protected-on: it reads the companion where the platform's protection does not apply, so drop the key";

/// The two forms of thing that a rule can match, which decide whether the
/// rule may carry the key `overridable` (see [`check_overridable`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// A rule for regular files: an extension, an exact file name or a
    /// pattern for names of files.
    File,
    /// A rule for folders: an exact directory name or a pattern for names
    /// of directories.
    Folder,
}

/// An error found in a data file: which file, and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SchemaError {
    /// The name of the data file, as shown to the person reading the error.
    pub(crate) file: String,
    /// What is wrong, naming the entry concerned where there is one.
    pub(crate) message: String,
}

impl fmt::Display for SchemaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // "data/extensions.toml: [[entry]] number 3 ("Tmp"): ..." — the file
        // first, so that an editor's error parser can jump to it.
        write!(formatter, "{}: {}", self.file, self.message)
    }
}

impl std::error::Error for SchemaError {}

/// One validated rule, owned, ready to be turned into code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    /// The extension, file name, directory name, pattern or directory
    /// pattern that the rule matches.
    pub(crate) key: String,
    /// The category, one of [`CATEGORIES`].
    pub(crate) category: String,
    /// Whether a match may be deleted automatically.
    pub(crate) safe: bool,
    /// Whether the rule is a companion pattern (always `false` for every
    /// other kind of rule).
    pub(crate) companion: bool,
    /// Whether the rule names a describer, which holds metadata about the
    /// other entries of its folder (always `false` for extensions, patterns
    /// and directory patterns).
    pub(crate) describer: bool,
    /// Whether the `unsafe` option may delete what the rule matches, as
    /// written: `Some` on an unsafe file rule (where it is required) and
    /// `None` on every other rule (where it is refused), once the rule is
    /// validated (see [`check_overridable`]).
    pub(crate) overridable: Option<bool>,
    /// The one platform on which the protection of a companion or a
    /// describer applies, as written (`"macos"`), or `None` where it applies
    /// everywhere (see [`check_protected_on`]).
    pub(crate) protected_on: Option<String>,
    /// The age in hours after which a file the rule matches is junk without
    /// the `unsafe` option, as written (see [`check_age`]).
    pub(crate) junk_after_hours: Option<i64>,
    /// The age in hours after which a file the rule matches is junk with
    /// the `unsafe` option, as written (see [`check_age`]).
    pub(crate) overridable_after_hours: Option<i64>,
    /// The format in which a companion is read where its platform's
    /// protection does not apply, as written (`"appledouble"`; see
    /// [`check_fork_check`]).
    pub(crate) fork_check: Option<String>,
    /// Why the rule exists, and, for an unsafe rule, why it is unsafe.
    pub(crate) note: Option<String>,
}

/// The validated contents of both data files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tables {
    /// The extension rules, sorted bytewise by extension.
    pub(crate) extensions: Vec<Record>,
    /// The exact file-name rules, sorted bytewise by name.
    pub(crate) filenames: Vec<Record>,
    /// The exact directory-name rules, sorted bytewise by name.
    pub(crate) directories: Vec<Record>,
    /// The pattern rules, in the order of the data file (the order decides
    /// which of two equally specific matches is reported).
    pub(crate) patterns: Vec<Record>,
    /// The directory-pattern rules, in the order of the data file (the
    /// order decides which of two matches is reported).
    pub(crate) directory_patterns: Vec<Record>,
    /// The names of the unsafe directory-name rules by which a folder name
    /// is looked up without regard to ASCII case (see
    /// [`FilenameTables::folded_unsafe_directories`]).
    pub(crate) folded_unsafe_directories: Vec<String>,
}

/// The `[meta]` table that opens every data file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    /// The schema version; must equal [`SCHEMA_VERSION`].
    schema: i64,
    /// The kind of the file; must name the file being read.
    kind: String,
}

/// An `[[entry]]` of `data/extensions.toml`, as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExtension {
    /// The extension, without its leading dot.
    ext: String,
    /// The category.
    category: String,
    /// Whether deletion is safe.
    safe: bool,
    /// Whether the `unsafe` option may delete a match: required when `safe`
    /// is `false`, refused otherwise (see [`check_overridable`]).
    overridable: Option<bool>,
    /// Never allowed on an extension, which is neither a companion nor a
    /// describer; read so that it is refused in the words of the other
    /// tables (see [`check_protected_on`]).
    #[serde(rename = "protected-on")]
    protected_on: Option<String>,
    /// The age in hours after which a match is junk without the `unsafe`
    /// option (see [`check_age`]).
    #[serde(rename = "junk-after-hours")]
    junk_after_hours: Option<i64>,
    /// The age in hours after which a match is junk with the `unsafe`
    /// option (see [`check_age`]).
    #[serde(rename = "overridable-after-hours")]
    overridable_after_hours: Option<i64>,
    /// Whether a companion is still kept, off the platform it names in
    /// `protected-on`, when reading it finds a resource fork with content
    /// (see [`check_fork_check`]).
    #[serde(rename = "fork-check")]
    fork_check: Option<String>,
    /// The optional note.
    note: Option<String>,
}

/// An `[[entry]]` or a `[[directory]]` of `data/filenames.toml`, as written:
/// both are keyed by an exact name.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawName {
    /// The exact name.
    name: String,
    /// The category.
    category: String,
    /// Whether deletion is safe.
    safe: bool,
    /// Whether the file or directory describes the other entries of its
    /// folder. Required, like `safe`, because it changes what a match means.
    describer: bool,
    /// Whether the `unsafe` option may delete a match: required on an
    /// unsafe `[[entry]]`, refused on a safe one and on every `[[directory]]`
    /// (see [`check_overridable`]).
    overridable: Option<bool>,
    /// The platform on which the protection of a describer applies (see
    /// [`check_protected_on`]).
    #[serde(rename = "protected-on")]
    protected_on: Option<String>,
    /// The age in hours after which a match is junk without the `unsafe`
    /// option (see [`check_age`]).
    #[serde(rename = "junk-after-hours")]
    junk_after_hours: Option<i64>,
    /// The age in hours after which a match is junk with the `unsafe`
    /// option (see [`check_age`]).
    #[serde(rename = "overridable-after-hours")]
    overridable_after_hours: Option<i64>,
    /// Whether a companion is still kept, off the platform it names in
    /// `protected-on`, when reading it finds a resource fork with content
    /// (see [`check_fork_check`]).
    #[serde(rename = "fork-check")]
    fork_check: Option<String>,
    /// The optional note.
    note: Option<String>,
}

/// A `[[pattern]]` of `data/filenames.toml`, as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPattern {
    /// The pattern, in which `*` stands for any run of characters.
    glob: String,
    /// The category.
    category: String,
    /// Whether deletion is safe.
    safe: bool,
    /// Whether the pattern names companion files. Required, like `safe`,
    /// because it changes what a match means.
    companion: bool,
    /// Whether the `unsafe` option may delete a match: required when `safe`
    /// is `false`, refused otherwise (see [`check_overridable`]).
    overridable: Option<bool>,
    /// The platform on which the protection of a companion applies (see
    /// [`check_protected_on`]).
    #[serde(rename = "protected-on")]
    protected_on: Option<String>,
    /// The age in hours after which a match is junk without the `unsafe`
    /// option (see [`check_age`]).
    #[serde(rename = "junk-after-hours")]
    junk_after_hours: Option<i64>,
    /// The age in hours after which a match is junk with the `unsafe`
    /// option (see [`check_age`]).
    #[serde(rename = "overridable-after-hours")]
    overridable_after_hours: Option<i64>,
    /// Whether a companion is still kept, off the platform it names in
    /// `protected-on`, when reading it finds a resource fork with content
    /// (see [`check_fork_check`]).
    #[serde(rename = "fork-check")]
    fork_check: Option<String>,
    /// The optional note.
    note: Option<String>,
}

/// A `[[directory-pattern]]` of `data/filenames.toml`, as written.
///
/// It has no `companion` key (a companion accompanies a file, not a
/// folder) and no `describer` key (a describer must be safe, and a
/// directory pattern never is), so either is refused as unknown.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDirectoryPattern {
    /// The pattern, in which `*` stands for any run of characters.
    glob: String,
    /// The category.
    category: String,
    /// Whether deletion is safe: required, like every `safe`, and refused
    /// unless `false` (see [`check_unsafe_only`]).
    safe: bool,
    /// Never allowed: a folder rule is never overridable. Read only so that
    /// a folder pattern that carries the key is refused in the words that
    /// refuse it on a `[[directory]]`, rather than as an unknown key (see
    /// [`check_overridable`]).
    overridable: Option<bool>,
    /// Never allowed: a directory pattern is never a describer. Read so that
    /// it is refused in the words of the other tables (see
    /// [`check_protected_on`]).
    #[serde(rename = "protected-on")]
    protected_on: Option<String>,
    /// The age in hours after which a match is junk without the `unsafe`
    /// option (see [`check_age`]).
    #[serde(rename = "junk-after-hours")]
    junk_after_hours: Option<i64>,
    /// The age in hours after which a match is junk with the `unsafe`
    /// option (see [`check_age`]).
    #[serde(rename = "overridable-after-hours")]
    overridable_after_hours: Option<i64>,
    /// Whether a companion is still kept, off the platform it names in
    /// `protected-on`, when reading it finds a resource fork with content
    /// (see [`check_fork_check`]).
    #[serde(rename = "fork-check")]
    fork_check: Option<String>,
    /// The note, which an unsafe rule must have.
    note: Option<String>,
}

/// The whole of `data/extensions.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtensionsFile {
    /// The `[meta]` table.
    meta: Meta,
    /// The `[[entry]]` tables (none is a valid, if useless, file).
    #[serde(default)]
    entry: Vec<RawExtension>,
}

/// The whole of `data/filenames.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilenamesFile {
    /// The `[meta]` table.
    meta: Meta,
    /// The `[[entry]]` tables: names of regular files.
    #[serde(default)]
    entry: Vec<RawName>,
    /// The `[[directory]]` tables: names of directories.
    #[serde(default)]
    directory: Vec<RawName>,
    /// The `[[pattern]]` tables.
    #[serde(default)]
    pattern: Vec<RawPattern>,
    /// The `[[directory-pattern]]` tables: patterns for names of
    /// directories.
    #[serde(default, rename = "directory-pattern")]
    directory_pattern: Vec<RawDirectoryPattern>,
}

/// Builds a [`SchemaError`] for `file` from anything printable.
fn error(file: &str, message: impl fmt::Display) -> SchemaError {
    SchemaError {
        file: file.to_owned(),
        message: message.to_string(),
    }
}

/// Checks the `[meta]` table: the schema version and the kind of the file.
fn check_meta(file: &str, meta: &Meta, expected_kind: &str) -> Result<(), SchemaError> {
    // A newer (or older) schema is refused outright: reading it with these
    // rules could silently misinterpret a key whose meaning has changed.
    if meta.schema != SCHEMA_VERSION {
        return Err(error(
            file,
            format!(
                "[meta] schema = {} is not supported; this build understands schema {SCHEMA_VERSION} only",
                meta.schema
            ),
        ));
    }
    // The kind guards against the two files being swapped or misnamed.
    if meta.kind != expected_kind {
        return Err(error(
            file,
            format!(
                "[meta] kind = {:?}, but this file must hold kind = {expected_kind:?}",
                meta.kind
            ),
        ));
    }
    Ok(())
}

/// Checks an extension: length and alphabet.
///
/// The alphabet excludes upper case (matching is case-insensitive, so the
/// data holds the canonical lower-case form) and the dot (an extension is
/// what follows the last dot of a name, so it can never contain one).
pub(crate) fn check_extension(ext: &str) -> Result<(), String> {
    if ext.is_empty() || ext.len() > MAX_EXTENSION_LEN {
        return Err(format!(
            "extension {ext:?} must be 1 to {MAX_EXTENSION_LEN} characters long"
        ));
    }
    // Letters and digits may start an extension; '-' and '_' may only
    // follow (an extension such as "-x" is almost certainly a typing error).
    let valid_byte = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let bytes = ext.as_bytes();
    if !valid_byte(bytes[0]) {
        return Err(format!(
            "extension {ext:?} must start with a lower-case letter or a digit"
        ));
    }
    if let Some(bad) = bytes
        .iter()
        .find(|&&byte| !(valid_byte(byte) || byte == b'-' || byte == b'_'))
    {
        return Err(format!(
            "extension {ext:?} contains {:?}; only a-z, 0-9, '-' and '_' are allowed",
            char::from(*bad)
        ));
    }
    Ok(())
}

/// Checks the characters shared by names and patterns: no path separator
/// of any platform, no NUL and no other control character (exactly the
/// Unicode category Cc, which the Python package checks the same way).
fn check_name_characters(what: &str, text: &str) -> Result<(), String> {
    if text.is_empty() || text.len() > MAX_NAME_LEN {
        return Err(format!(
            "{what} {text:?} must be 1 to {MAX_NAME_LEN} bytes long"
        ));
    }
    if let Some(bad) = text
        .chars()
        .find(|&character| character == '/' || character == '\\' || character.is_control())
    {
        return Err(format!(
            "{what} {text:?} contains {bad:?}; path separators and control characters are not allowed"
        ));
    }
    Ok(())
}

/// Checks an exact name of `what` (a file or a directory): the shared
/// characters, and not one of the directory links `.` and `..`.
fn check_exact_name(what: &str, name: &str) -> Result<(), String> {
    check_name_characters(what, name)?;
    if name == "." || name == ".." {
        return Err(format!(
            "{what} {name:?} names a directory link, which is never junk"
        ));
    }
    Ok(())
}

/// Checks an exact file name.
pub(crate) fn check_filename(name: &str) -> Result<(), String> {
    check_exact_name("file name", name)
}

/// Checks an exact directory name.
pub(crate) fn check_directory(name: &str) -> Result<(), String> {
    check_exact_name("directory name", name)
}

/// Checks a pattern for names of regular files: at least one `*`, no
/// reserved characters, no `**`, and enough literal characters to be
/// specific.
pub(crate) fn check_pattern(glob: &str) -> Result<(), String> {
    check_glob("pattern", glob, "an [[entry]]")
}

/// Checks a pattern for names of directories, by the rules of a pattern
/// for names of files (see [`check_pattern`]): the two kinds share one
/// syntax and one matcher, and differ only in what they match and in how
/// letters compare.
pub(crate) fn check_directory_pattern(glob: &str) -> Result<(), String> {
    check_glob("directory pattern", glob, "a [[directory]]")
}

/// Checks a pattern of either kind, called `what` in messages
/// (`"pattern"` or `"directory pattern"`), whose exact counterpart belongs
/// in `exact_table` (`"an [[entry]]"` or `"a [[directory]]"`).
fn check_glob(what: &str, glob: &str, exact_table: &str) -> Result<(), String> {
    check_name_characters(what, glob)?;
    // A pattern without '*' would match one name only: that is an exact
    // name, which belongs in the table of exact names.
    if !glob.contains('*') {
        return Err(format!(
            "{what} {glob:?} has no '*'; an exact name belongs in {exact_table} table"
        ));
    }
    // '?', '[' and ']' have meanings in other glob dialects; reserving them
    // keeps a later schema free to adopt those meanings without changing
    // what any existing pattern matches.
    if let Some(bad) = glob
        .chars()
        .find(|character| matches!(character, '?' | '[' | ']'))
    {
        return Err(format!(
            "{what} {glob:?} contains {bad:?}, which is reserved for a later schema"
        ));
    }
    // "**" means the same as "*" here; the canonical form is enforced so
    // that two spellings of one pattern cannot both be listed.
    if glob.contains("**") {
        return Err(format!(
            "{what} {glob:?} contains \"**\"; write a single '*'"
        ));
    }
    let literals = glob.chars().filter(|&character| character != '*').count();
    if literals < MIN_PATTERN_LITERALS {
        return Err(format!(
            "{what} {glob:?} has {literals} literal character(s); at least {MIN_PATTERN_LITERALS} are required"
        ));
    }
    Ok(())
}

/// Checks that a directory pattern is unsafe.
///
/// A safe directory pattern would make junk of every folder whose name it
/// matches, and a junk folder is removed whole, whatever it holds: a
/// pattern would then remove folders that nobody has listed, by their
/// shape alone. Whether the data may ever do that is a separate decision
/// for the project owner, which neither schema 4 nor schema 5 takes, so it admits
/// directory patterns only as guards that stop a removal.
pub(crate) fn check_unsafe_only(safe: bool) -> Result<(), String> {
    if safe {
        return Err(
            "a directory pattern must be unsafe (safe = false): a safe one would remove the folders it matches whole, by pattern, which is a separate decision for the project owner"
                .to_owned(),
        );
    }
    Ok(())
}

/// Checks the form of a companion pattern: a prefix followed by a single
/// `*` at the end, so that what the `*` matches is exactly the name of the
/// accompanied file.
pub(crate) fn check_companion(glob: &str) -> Result<(), String> {
    if glob.find('*') != Some(glob.len() - 1) {
        return Err(format!(
            "companion pattern {glob:?} must be a prefix followed by a single '*' at its end"
        ));
    }
    Ok(())
}

/// Checks the fields that every rule has: the category, and the note
/// (required for an unsafe rule; when present, one tidy line).
pub(crate) fn check_common(category: &str, safe: bool, note: Option<&str>) -> Result<(), String> {
    if !CATEGORIES.contains(&category) {
        return Err(format!(
            "category {category:?} is not one of {}",
            CATEGORIES.join(", ")
        ));
    }
    match note {
        // An unsafe rule must explain itself: the note is what a refused
        // removal shows the person who asked for it.
        None if !safe => Err("an entry with safe = false must explain why in its note".to_owned()),
        None => Ok(()),
        Some(text) => {
            if text.trim().is_empty() {
                Err("note is empty".to_owned())
            } else if text.trim() != text {
                Err(format!("note {text:?} has leading or trailing white space"))
            } else if text.chars().any(char::is_control) {
                Err(format!("note {text:?} contains a control character"))
            } else if text.chars().count() > MAX_NOTE_LEN {
                Err(format!("note is longer than {MAX_NOTE_LEN} characters"))
            } else {
                Ok(())
            }
        }
    }
}

// The three raw shapes become one Record: every kind of rule carries the
// same fields once its key has been validated.

impl From<RawExtension> for Record {
    fn from(raw: RawExtension) -> Self {
        Self {
            key: raw.ext,
            category: raw.category,
            safe: raw.safe,
            companion: false,
            describer: false,
            overridable: raw.overridable,
            protected_on: raw.protected_on,
            junk_after_hours: raw.junk_after_hours,
            overridable_after_hours: raw.overridable_after_hours,
            fork_check: raw.fork_check,
            note: raw.note,
        }
    }
}

impl From<RawName> for Record {
    fn from(raw: RawName) -> Self {
        Self {
            key: raw.name,
            category: raw.category,
            safe: raw.safe,
            companion: false,
            describer: raw.describer,
            overridable: raw.overridable,
            protected_on: raw.protected_on,
            junk_after_hours: raw.junk_after_hours,
            overridable_after_hours: raw.overridable_after_hours,
            fork_check: raw.fork_check,
            note: raw.note,
        }
    }
}

impl From<RawPattern> for Record {
    fn from(raw: RawPattern) -> Self {
        Self {
            key: raw.glob,
            category: raw.category,
            safe: raw.safe,
            companion: raw.companion,
            describer: false,
            overridable: raw.overridable,
            protected_on: raw.protected_on,
            junk_after_hours: raw.junk_after_hours,
            overridable_after_hours: raw.overridable_after_hours,
            fork_check: raw.fork_check,
            note: raw.note,
        }
    }
}

impl From<RawDirectoryPattern> for Record {
    fn from(raw: RawDirectoryPattern) -> Self {
        Self {
            key: raw.glob,
            category: raw.category,
            safe: raw.safe,
            // Neither flag exists for a directory pattern (see the raw type).
            companion: false,
            describer: false,
            overridable: raw.overridable,
            protected_on: raw.protected_on,
            junk_after_hours: raw.junk_after_hours,
            overridable_after_hours: raw.overridable_after_hours,
            fork_check: raw.fork_check,
            note: raw.note,
        }
    }
}

/// Checks the flags that change what a match means: a companion or a
/// describer is junk only under a condition, which means nothing for a rule
/// that is never junk, so both must be safe.
pub(crate) fn check_flags(safe: bool, companion: bool, describer: bool) -> Result<(), String> {
    if companion && !safe {
        return Err(
            "a companion pattern must be safe; an unsafe one is never junk, so drop the companion flag".to_owned(),
        );
    }
    if describer && !safe {
        return Err(
            "a describer must be safe; an unsafe one is never junk, so drop the describer flag"
                .to_owned(),
        );
    }
    Ok(())
}

/// Checks the key `overridable` of a rule of the form `form`, safe or not:
/// written exactly where it belongs (schema 5).
///
/// It is required on an unsafe file rule, so that whether the `unsafe`
/// option may delete what the rule matches is never left to a default
/// (the owner's decision of 2nd December 2026: each rule is reviewed and
/// marked); it is refused on a safe rule, which is junk without it, and on
/// every folder rule, because the option never removes a folder (trash,
/// snapshots, version stores). A folder rule is refused first, whatever its
/// `safe`, so that the refusal says the one thing that is wrong with it.
pub(crate) fn check_overridable(
    form: Form,
    safe: bool,
    overridable: Option<bool>,
) -> Result<(), String> {
    match (form, safe, overridable) {
        (Form::Folder, _, Some(_)) => Err(OVERRIDABLE_ON_FOLDER.to_owned()),
        (Form::File, true, Some(_)) => Err(OVERRIDABLE_ON_SAFE.to_owned()),
        (Form::File, false, None) => Err(OVERRIDABLE_MISSING.to_owned()),
        _ => Ok(()),
    }
}

/// Checks the key `protected-on` of a rule that is a companion or a
/// describer, or neither (schema 5; the owner's decision 7 of 2nd December
/// 2026).
///
/// It limits the protection of a companion or a describer to one platform,
/// so it means nothing on any other rule, and is refused there first; its
/// value must then be a platform that this schema knows ([`PLATFORMS`]).
pub(crate) fn check_protected_on(
    companion: bool,
    describer: bool,
    protected_on: Option<&str>,
) -> Result<(), String> {
    match protected_on {
        None => Ok(()),
        Some(_) if !(companion || describer) => Err(PROTECTED_ON_MISPLACED.to_owned()),
        Some(platform) if PLATFORMS.contains(&platform) => Ok(()),
        Some(platform) => Err(format!(
            "protected-on = {platform:?} names no platform that this schema knows: the only value is \"macos\""
        )),
    }
}

/// Checks the keys that judge a file by its age, `junk-after-hours` and
/// `overridable-after-hours` (schema 5; the owner's decision 9 of 2nd
/// December 2026), given in that order in `ages`, on a rule of the form
/// `form`, safe and overridable or not.
///
/// They belong to an unsafe file rule that is not overridable (a folder is
/// never judged by its age, a safe rule is junk at any age, and an
/// overridable rule at any age with the unsafe option), and each must be a
/// positive number of hours; when both are given, the unsafe option may
/// only shorten the wait. A misplaced key is refused before its value.
pub(crate) fn check_age(
    form: Form,
    safe: bool,
    overridable: Option<bool>,
    ages: [Option<i64>; 2],
) -> Result<(), String> {
    for (key, value) in AGE_KEYS.into_iter().zip(ages) {
        let Some(hours) = value else {
            continue;
        };
        if form == Form::Folder {
            return Err(format!(
                "{key} is never on a folder rule: no folder is judged by its age, so drop the key"
            ));
        }
        if safe {
            return Err(format!(
                "{key} belongs to unsafe file rules only: a safe rule is junk at any age, so drop the key"
            ));
        }
        if overridable == Some(true) {
            return Err(format!(
                "{key} belongs to rules that are not overridable: an overridable rule is junk with the unsafe option at any age, so drop the key"
            ));
        }
        if hours <= 0 {
            return Err(format!(
                "{key} = {hours} must be a positive number of hours"
            ));
        }
    }
    if let [Some(junk), Some(allowed)] = ages
        && allowed >= junk
    {
        return Err(format!(
            "overridable-after-hours = {allowed} must be smaller than junk-after-hours = {junk}: the unsafe option may only shorten the wait"
        ));
    }
    Ok(())
}

/// Checks the key `fork-check` of a rule, a companion or not, naming
/// `protected-on` or not (schema 5; the owner's decision 14 of 2nd December
/// 2026): it belongs to a companion rule that limits its protection to one
/// platform, since it says how the companion is read on every other, and
/// its value must be a format that this schema knows ([`FORK_FORMATS`]).
/// A misplaced key is refused before its value.
pub(crate) fn check_fork_check(
    companion: bool,
    protected_on: Option<&str>,
    fork_check: Option<&str>,
) -> Result<(), String> {
    match fork_check {
        None => Ok(()),
        Some(_) if !companion || protected_on.is_none() => Err(FORK_CHECK_MISPLACED.to_owned()),
        Some(format) if FORK_FORMATS.contains(&format) => Ok(()),
        Some(format) => Err(format!(
            "fork-check = {format:?} names no format that this schema knows: the only value is \"appledouble\""
        )),
    }
}

/// The check that the key of one kind of rule must pass.
type KeyCheck = fn(&Record) -> Result<(), String>;

/// Checks the key of an extension rule.
fn extension_rule(record: &Record) -> Result<(), String> {
    check_extension(&record.key)
}

/// Checks the key of an exact file-name rule.
fn filename_rule(record: &Record) -> Result<(), String> {
    check_filename(&record.key)
}

/// Checks the key of an exact directory-name rule.
fn directory_rule(record: &Record) -> Result<(), String> {
    check_directory(&record.key)
}

/// Checks the key of a pattern rule, and its form if it is a companion.
fn pattern_rule(record: &Record) -> Result<(), String> {
    check_pattern(&record.key)?;
    if record.companion {
        check_companion(&record.key)?;
    }
    Ok(())
}

/// Checks the key of a directory-pattern rule, and that the rule is unsafe
/// (before the shared fields, as a companion's form is checked: the Python
/// package checks in the same order, so that both name the same defect of
/// an entry that has several).
fn directory_pattern_rule(record: &Record) -> Result<(), String> {
    check_directory_pattern(&record.key)?;
    check_unsafe_only(record.safe)
}

/// Validates one rule as written (`raw`, the `index`-th of `table` in
/// `file`, of the form and with the check of its key that `rules` gives),
/// prefixing any error with the position and key of the entry so that it
/// can be found.
///
/// The checks run in this order, which the Python package follows, so that
/// both name the same defect of an entry that has several: the key, the
/// shared fields, the flags, `overridable`, the ages, `protected-on`, and
/// then `fork-check`.
fn validate_record(
    file: &str,
    table: &str,
    index: usize,
    raw: Record,
    (form, check_key): (Form, KeyCheck),
) -> Result<Record, SchemaError> {
    // Positions are counted from one, as a person counts the tables.
    let place = |message: String| {
        error(
            file,
            format!(
                "[[{table}]] number {} ({:?}): {message}",
                index + 1,
                raw.key
            ),
        )
    };
    check_key(&raw).map_err(place)?;
    check_common(&raw.category, raw.safe, raw.note.as_deref()).map_err(place)?;
    check_flags(raw.safe, raw.companion, raw.describer).map_err(place)?;
    check_overridable(form, raw.safe, raw.overridable).map_err(place)?;
    check_age(
        form,
        raw.safe,
        raw.overridable,
        [raw.junk_after_hours, raw.overridable_after_hours],
    )
    .map_err(place)?;
    check_protected_on(raw.companion, raw.describer, raw.protected_on.as_deref()).map_err(place)?;
    check_fork_check(
        raw.companion,
        raw.protected_on.as_deref(),
        raw.fork_check.as_deref(),
    )
    .map_err(place)?;
    Ok(raw)
}

/// Validates every rule of one table, in order, and rejects duplicates;
/// `rules` gives the form of the table's rules and the check of their keys.
fn validate_table<T: Into<Record>>(
    file: &str,
    table: &str,
    raws: Vec<T>,
    rules: (Form, KeyCheck),
) -> Result<Vec<Record>, SchemaError> {
    let records = raws
        .into_iter()
        .enumerate()
        .map(|(index, raw)| validate_record(file, table, index, raw.into(), rules))
        .collect::<Result<Vec<_>, _>>()?;
    check_unique(file, table, &records)?;
    Ok(records)
}

/// Rejects a key that occurs twice in one table (two rules for one name
/// could disagree, and which one won would depend on the file's order).
fn check_unique(file: &str, table: &str, records: &[Record]) -> Result<(), SchemaError> {
    let mut seen = BTreeSet::new();
    for record in records {
        if !seen.insert(record.key.as_str()) {
            return Err(error(
                file,
                format!("[[{table}]] {:?} occurs more than once", record.key),
            ));
        }
    }
    Ok(())
}

/// Sorts records bytewise by key, the order binary search relies on (and
/// the order the Python package uses, so both list their tables alike).
fn sort_by_key(records: &mut [Record]) {
    records.sort_by(|left, right| left.key.as_bytes().cmp(right.key.as_bytes()));
}

/// Parses and validates the text of `data/extensions.toml`, returning its
/// rules sorted bytewise by extension.
pub(crate) fn parse_extensions(file: &str, text: &str) -> Result<Vec<Record>, SchemaError> {
    let parsed: ExtensionsFile = toml::from_str(text).map_err(|cause| error(file, cause))?;
    check_meta(file, &parsed.meta, "extensions")?;
    let mut records = validate_table(file, "entry", parsed.entry, (Form::File, extension_rule))?;
    sort_by_key(&mut records);
    Ok(records)
}

/// The rules of `data/filenames.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FilenameTables {
    /// The exact file names, sorted bytewise.
    pub(crate) names: Vec<Record>,
    /// The exact directory names, sorted bytewise.
    pub(crate) directories: Vec<Record>,
    /// The patterns, in file order.
    pub(crate) patterns: Vec<Record>,
    /// The directory patterns, in file order.
    pub(crate) directory_patterns: Vec<Record>,
    /// The names of the unsafe exact directory rules by which a folder name
    /// that no exact rule names is looked up without regard to ASCII case:
    /// of names that are equal without regard to ASCII case (`$Recycle.Bin`
    /// and `$RECYCLE.BIN`), only the first in the data file, so that both
    /// libraries name the same rule for `$recycle.bin`; sorted bytewise by
    /// the name folded to ASCII lower case, the order of the look-up.
    pub(crate) folded_unsafe_directories: Vec<String>,
}

/// Parses and validates the text of `data/filenames.toml`, and the rules
/// that bind its folder rules together (see [`check_directory_shadowing`]).
pub(crate) fn parse_filenames(file: &str, text: &str) -> Result<FilenameTables, SchemaError> {
    let parsed: FilenamesFile = toml::from_str(text).map_err(|cause| error(file, cause))?;
    check_meta(file, &parsed.meta, "filenames")?;
    let mut names = validate_table(file, "entry", parsed.entry, (Form::File, filename_rule))?;
    sort_by_key(&mut names);
    let mut directories = validate_table(
        file,
        "directory",
        parsed.directory,
        (Form::Folder, directory_rule),
    )?;
    // The order of the file decides which of two unsafe names that differ
    // only in ASCII case a folder name in a third spelling finds, so the
    // index is taken before the table is sorted.
    let folded_unsafe_directories = fold_unsafe_directories(&directories);
    sort_by_key(&mut directories);
    // Patterns keep the order of the file: among several matching safe
    // patterns, the first in the file decides.
    let patterns = validate_table(file, "pattern", parsed.pattern, (Form::File, pattern_rule))?;
    // So do directory patterns: of two that match, the first is reported.
    let directory_patterns = validate_table(
        file,
        "directory-pattern",
        parsed.directory_pattern,
        (Form::Folder, directory_pattern_rule),
    )?;
    check_directory_shadowing(file, &directories, &directory_patterns)?;
    Ok(FilenameTables {
        names,
        directories,
        patterns,
        directory_patterns,
        folded_unsafe_directories,
    })
}

/// The names of the unsafe rules of `directories` (in the order of the
/// data file) by which a folder name is looked up without regard to ASCII
/// case: of names equal in that comparison, the first alone, sorted
/// bytewise by the name folded to ASCII lower case (see
/// [`FilenameTables::folded_unsafe_directories`]).
fn fold_unsafe_directories(directories: &[Record]) -> Vec<String> {
    let mut folded: BTreeMap<Vec<u8>, &str> = BTreeMap::new();
    for record in directories.iter().filter(|record| !record.safe) {
        // The first in the file keeps its place; a later one that folds
        // alike is never found this way (it is still found exactly).
        folded
            .entry(record.key.as_bytes().to_ascii_lowercase())
            .or_insert(&record.key);
    }
    // A BTreeMap iterates in the order of its keys: the folded names,
    // bytewise, which is the order the binary search of the look-up needs.
    folded.into_values().map(str::to_owned).collect()
}

/// Rejects a safe exact directory name (junk or describer) that an unsafe
/// directory name, or an unsafe directory pattern, matches without regard
/// to ASCII case.
///
/// An unsafe folder rule matches a folder name in any ASCII case, because a
/// case-insensitive volume opens `.Trashes` when asked for `.trashes`; but
/// an exact name decides alone, so a safe `.trashes` beside the unsafe
/// `.Trashes` would make junk of one spelling of a folder that is unsafe in
/// every other, and nothing at run time would show it. `directories` must
/// be sorted bytewise, as [`parse_filenames`] sorts them, so that the first
/// offending pair is the one the Python package reports; an unsafe name is
/// reported before an unsafe pattern, and patterns in the order of the
/// data file. Two unsafe rules that differ only in case (`$Recycle.Bin` and
/// `$RECYCLE.BIN`) are allowed: both refuse.
pub(crate) fn check_directory_shadowing(
    file: &str,
    directories: &[Record],
    directory_patterns: &[Record],
) -> Result<(), SchemaError> {
    for safe in directories.iter().filter(|record| record.safe) {
        let bytes = safe.key.as_bytes();
        let by_name = directories
            .iter()
            .find(|other| !other.safe && other.key.as_bytes().eq_ignore_ascii_case(bytes))
            .map(|record| ("directory name", record));
        let shadowed = by_name.or_else(|| {
            directory_patterns
                .iter()
                .find(|pattern| {
                    !pattern.safe && glob_matches_ignoring_ascii_case(pattern.key.as_bytes(), bytes)
                })
                .map(|record| ("directory pattern", record))
        });
        if let Some((kind, record)) = shadowed {
            return Err(error(
                file,
                format!(
                    "[[directory]] {:?} is safe, but the unsafe {kind} {:?} also matches it, without regard to ASCII case as every unsafe folder rule matches; an exact name decides alone, so it would make junk of one spelling of a folder that is unsafe in every other: mark the name unsafe, or remove it",
                    safe.key, record.key
                ),
            ));
        }
    }
    Ok(())
}

/// Rejects a safe exact file name that an unsafe pattern or an unsafe
/// extension also matches.
///
/// An exact name decides on its own, so such a pair would make junk of a
/// name that another rule calls unsafe, and nothing at run time would show
/// it. `extensions` must be sorted bytewise, as [`parse_extensions`]
/// returns them.
pub(crate) fn check_shadowing(
    file: &str,
    names: &[Record],
    patterns: &[Record],
    extensions: &[Record],
) -> Result<(), SchemaError> {
    for name in names.iter().filter(|record| record.safe) {
        let bytes = name.key.as_bytes();
        let pattern = patterns
            .iter()
            .find(|pattern| !pattern.safe && glob_matches(pattern.key.as_bytes(), bytes));
        // Extensions are listed in lower case and matched without regard to
        // ASCII case, so the name's extension is folded before the lookup.
        let extension = extension(bytes).and_then(|ext| {
            let folded = ext.to_ascii_lowercase();
            extensions
                .binary_search_by(|record| record.key.as_bytes().cmp(&folded))
                .ok()
                .map(|index| &extensions[index])
                .filter(|record| !record.safe)
        });
        let shadowed = pattern
            .map(|record| ("pattern", record))
            .or_else(|| extension.map(|record| ("extension", record)));
        if let Some((kind, record)) = shadowed {
            return Err(error(
                file,
                format!(
                    "[[entry]] {:?} is safe, but the unsafe {kind} {:?} also matches it; an exact name decides alone, so it would silently override that rule: mark the name unsafe, or remove it",
                    name.key, record.key
                ),
            ));
        }
    }
    Ok(())
}

/// Parses and validates both data files.
pub(crate) fn parse(extensions_text: &str, filenames_text: &str) -> Result<Tables, SchemaError> {
    let extensions = parse_extensions("data/extensions.toml", extensions_text)?;
    let filenames = parse_filenames("data/filenames.toml", filenames_text)?;
    check_shadowing(
        "data/filenames.toml",
        &filenames.names,
        &filenames.patterns,
        &extensions,
    )?;
    Ok(Tables {
        extensions,
        filenames: filenames.names,
        directories: filenames.directories,
        patterns: filenames.patterns,
        directory_patterns: filenames.directory_patterns,
        folded_unsafe_directories: filenames.folded_unsafe_directories,
    })
}

/// The name of the `Category` variant for a validated category string.
fn category_variant(category: &str) -> &'static str {
    match category {
        "temp" => "Temp",
        "backup" => "Backup",
        "cache" => "Cache",
        "lock" => "Lock",
        "crash" => "Crash",
        "os-metadata" => "OsMetadata",
        "download" => "Download",
        // check_common admits nothing else, so this is "build-artifact".
        _ => "BuildArtifact",
    }
}

/// The Rust expression of a validated `protected-on`: `None`, or the
/// `Platform` variant that its value names ([`PLATFORMS`] holds only
/// `"macos"`).
fn platform_expression(protected_on: Option<&str>) -> &'static str {
    match protected_on {
        None => "None",
        // check_protected_on admits no other value.
        Some(_) => "Some(Platform::MacOs)",
    }
}

/// The Rust expression of a validated `fork-check`: `None`, or the
/// `ForkCheck` variant that its value names ([`FORK_FORMATS`] holds only
/// `"appledouble"`).
fn fork_expression(fork_check: Option<&str>) -> &'static str {
    match fork_check {
        None => "None",
        // check_fork_check admits no other value.
        Some(_) => "Some(ForkCheck::AppleDouble)",
    }
}

/// The Rust expression of a validated number of hours: `None`, or
/// `Some(n)`, positive, as an unsigned number.
fn hours_expression(hours: Option<i64>) -> String {
    hours.map_or_else(|| "None".to_owned(), |hours| format!("Some({hours})"))
}

/// Renders one table of rules as a documented Rust `static` array.
fn render_table(output: &mut String, name: &str, kind: &str, doc: &str, records: &[Record]) {
    use std::fmt::Write as _;
    // Writing to a String cannot fail, so the results are ignored.
    let _ = writeln!(output, "/// {doc}");
    let _ = writeln!(
        output,
        "pub(crate) static {name}: [Rule; {}] = [",
        records.len()
    );
    for record in records {
        // Debug formatting of a str yields a valid Rust string literal, with
        // quotes and backslashes escaped.
        let note = record
            .note
            .as_ref()
            .map_or_else(|| "None".to_owned(), |text| format!("Some({text:?})"));
        let _ = writeln!(
            output,
            "    Rule {{ kind: RuleKind::{kind}, key: {:?}, category: Category::{}, safe: {}, companion: {}, describer: {}, overridable: {}, protected_on: {}, junk_after_hours: {}, overridable_after_hours: {}, fork_check: {}, note: {note} }},",
            record.key,
            category_variant(&record.category),
            record.safe,
            record.companion,
            record.describer,
            // Validated: true only on an unsafe file rule so marked.
            record.overridable == Some(true),
            platform_expression(record.protected_on.as_deref()),
            hours_expression(record.junk_after_hours),
            hours_expression(record.overridable_after_hours),
            fork_expression(record.fork_check.as_deref()),
        );
    }
    let _ = writeln!(output, "];");
    let _ = writeln!(output);
}

/// Renders the index by which a folder name is looked up among the unsafe
/// directory rules without regard to ASCII case: a static array of
/// references into `DIRECTORIES`, one for each name of `folded` (the names
/// of [`FilenameTables::folded_unsafe_directories`], in their order), so
/// that the look-up is a binary search over the rules themselves, with
/// nothing copied and nothing allocated.
fn render_folded(output: &mut String, directories: &[Record], folded: &[String]) {
    use std::fmt::Write as _;
    // Writing to a String cannot fail, so the results are ignored.
    let _ = writeln!(
        output,
        "/// The unsafe directory-name rules, for the look-up of a folder name without regard to\n\
         /// ASCII case: references into [`DIRECTORIES`], sorted bytewise by the name folded to ASCII\n\
         /// lower case; of names equal in that comparison, only the first in the data file."
    );
    let _ = writeln!(
        output,
        "pub(crate) static FOLDED_UNSAFE_DIRECTORIES: [&Rule; {}] = [",
        folded.len()
    );
    for name in folded {
        // Every name of the index is the name of a rule of the table, which
        // is sorted bytewise, so the search always finds it; the index is
        // the position that the reference names. Were it ever not found,
        // the build would stop here rather than point at another rule.
        let index = directories
            .binary_search_by(|record| record.key.as_bytes().cmp(name.as_bytes()))
            .expect("every folded name is the name of a directory rule");
        let _ = writeln!(output, "    &DIRECTORIES[{index}],");
    }
    let _ = writeln!(output, "];");
    let _ = writeln!(output);
}

/// Renders the validated tables as the Rust source that `src/data.rs`
/// includes. The output depends only on the data, so it is reproducible.
pub(crate) fn render(tables: &Tables) -> String {
    use std::fmt::Write as _;
    let mut output = String::from(
        "// @generated by build.rs from data/extensions.toml and data/filenames.toml.\n\
         // Do not edit: change the data files instead.\n\n",
    );
    // The order of the tables is the order of the documentation of the
    // schema; the index of the unsafe directory names follows the tables it
    // refers to.
    render_table(
        &mut output,
        "EXTENSIONS",
        "Extension",
        "The extension rules, sorted bytewise by extension.",
        &tables.extensions,
    );
    render_table(
        &mut output,
        "FILENAMES",
        "Filename",
        "The exact file-name rules, sorted bytewise by name.",
        &tables.filenames,
    );
    render_table(
        &mut output,
        "DIRECTORIES",
        "Directory",
        "The exact directory-name rules, sorted bytewise by name.",
        &tables.directories,
    );
    render_table(
        &mut output,
        "PATTERNS",
        "Pattern",
        "The pattern rules, in the order of the data file.",
        &tables.patterns,
    );
    render_table(
        &mut output,
        "DIRECTORY_PATTERNS",
        "DirectoryPattern",
        "The directory-pattern rules, in the order of the data file.",
        &tables.directory_patterns,
    );
    render_folded(
        &mut output,
        &tables.directories,
        &tables.folded_unsafe_directories,
    );
    // The longest extension bounds the stack buffer that the case-folding
    // lookup uses, so the lookup never allocates.
    let longest = tables
        .extensions
        .iter()
        .map(|record| record.key.len())
        .max()
        .unwrap_or(0);
    output.push_str("/// The length in bytes of the longest extension in [`EXTENSIONS`].\n");
    // Writing to a String cannot fail.
    let _ = writeln!(
        output,
        "pub(crate) const LONGEST_EXTENSION: usize = {longest};"
    );
    output
}

#[cfg(test)]
mod tests {
    //! Tests of every rule of the schema, and of the generated code.

    use super::*;

    /// A minimal, valid extensions file with the given entries appended.
    fn extensions_file(entries: &str) -> String {
        format!("[meta]\nschema = 5\nkind = \"extensions\"\n{entries}")
    }

    /// A minimal, valid filenames file with the given tables appended.
    fn filenames_file(tables: &str) -> String {
        format!("[meta]\nschema = 5\nkind = \"filenames\"\n{tables}")
    }

    /// A directory-pattern table with the given glob and `safe`, and a note.
    fn directory_pattern(glob: &str, safe: bool) -> String {
        format!(
            "[[directory-pattern]]\nglob = \"{glob}\"\ncategory = \"os-metadata\"\nsafe = {safe}\nnote = \"Why.\"\n"
        )
    }

    /// A directory table with the given name and `safe` (an unsafe one with
    /// a note, as the schema demands).
    fn directory(name: &str, safe: bool) -> String {
        let note = if safe { "" } else { "note = \"Why.\"\n" };
        format!(
            "[[directory]]\nname = \"{name}\"\ncategory = \"os-metadata\"\nsafe = {safe}\ndescriber = false\n{note}"
        )
    }

    /// A rule built by hand (a record says nothing of its kind, which its
    /// table gives), with a note when it is unsafe, as the schema demands
    /// (and no `overridable`, which no check across tables reads).
    fn record(key: &str, safe: bool) -> Record {
        Record {
            key: key.to_owned(),
            category: "temp".to_owned(),
            safe,
            companion: false,
            describer: false,
            overridable: None,
            protected_on: None,
            junk_after_hours: None,
            overridable_after_hours: None,
            fork_check: None,
            note: (!safe).then(|| "Why.".to_owned()),
        }
    }

    /// Parses an extensions file and returns the error message, which the
    /// test expects to exist.
    fn extensions_error(entries: &str) -> String {
        parse_extensions("x.toml", &extensions_file(entries))
            .expect_err("the data must be rejected")
            .to_string()
    }

    /// Parses a filenames file and returns the error message, which the
    /// test expects to exist.
    fn filenames_error(tables: &str) -> String {
        parse_filenames("f.toml", &filenames_file(tables))
            .expect_err("the data must be rejected")
            .to_string()
    }

    /// A pattern table with the given glob and companion flag.
    fn pattern(glob: &str, companion: bool) -> String {
        format!(
            "[[pattern]]\nglob = \"{glob}\"\ncategory = \"os-metadata\"\nsafe = true\ncompanion = {companion}\n"
        )
    }

    /// A valid file parses, and its entries come back sorted bytewise.
    #[test]
    fn valid_extensions_are_sorted() {
        let records = parse_extensions(
            "x.toml",
            &extensions_file(
                "[[entry]]\next = \"tmp\"\ncategory = \"temp\"\nsafe = true\n\
                 [[entry]]\next = \"bak\"\ncategory = \"backup\"\nsafe = false\noverridable = true\nnote = \"A backup.\"\n",
            ),
        )
        .expect("valid data");
        let keys: Vec<_> = records.iter().map(|record| record.key.as_str()).collect();
        assert_eq!(keys, ["bak", "tmp"]);
        assert_eq!(records[0].note.as_deref(), Some("A backup."));
        assert!(!records[0].safe);
        assert!(!records[0].companion);
        assert_eq!(records[0].overridable, Some(true));
        assert_eq!(records[1].overridable, None);
    }

    /// A file with no entries at all is valid and empty.
    #[test]
    fn empty_tables_are_valid() {
        let extensions = parse_extensions("x.toml", &extensions_file("")).expect("valid");
        assert_eq!(extensions.len(), 0);
        let tables = parse_filenames("f.toml", &filenames_file("")).expect("valid");
        assert_eq!(
            (
                tables.names.len(),
                tables.directories.len(),
                tables.patterns.len(),
                tables.directory_patterns.len(),
                tables.folded_unsafe_directories.len()
            ),
            (0, 0, 0, 0, 0)
        );
    }

    /// Text that is not TOML is reported with the file name.
    #[test]
    fn malformed_toml_is_rejected() {
        let message = parse_extensions("x.toml", "this is = = not toml")
            .expect_err("rejected")
            .to_string();
        assert!(message.starts_with("x.toml: "), "{message}");
    }

    /// The schema version and the kind of the file are both enforced; the
    /// files of jetsam 0.1.0, 0.2.0, 0.3.0 and 0.3.1 (versions 1 to 4) are
    /// refused, and so is a version yet to come, as a data file of either
    /// kind.
    #[test]
    fn meta_is_enforced() {
        for schema in [1, 2, 3, 4, 6] {
            let text = format!("[meta]\nschema = {schema}\nkind = \"extensions\"\n");
            let message = parse_extensions("x.toml", &text)
                .expect_err("rejected")
                .to_string();
            assert!(
                message.contains(&format!(
                    "schema = {schema} is not supported; this build understands schema 5 only"
                )),
                "{message}"
            );
            let text = format!("[meta]\nschema = {schema}\nkind = \"filenames\"\n");
            let message = parse_filenames("f.toml", &text)
                .expect_err("rejected")
                .to_string();
            assert!(
                message.contains(&format!("schema = {schema} is not supported")),
                "{message}"
            );
        }
        let wrong_kind = parse_extensions("x.toml", "[meta]\nschema = 5\nkind = \"filenames\"\n")
            .expect_err("rejected")
            .to_string();
        assert!(
            wrong_kind.contains("must hold kind = \"extensions\""),
            "{wrong_kind}"
        );
        let missing = parse_extensions(
            "x.toml",
            "[[entry]]\next = \"tmp\"\ncategory = \"temp\"\nsafe = true\n",
        )
        .expect_err("rejected")
        .to_string();
        assert!(missing.contains("missing field `meta`"), "{missing}");
    }

    /// `safe` has no default: leaving it out is an error, never "safe".
    #[test]
    fn safe_is_required() {
        let message = extensions_error("[[entry]]\next = \"tmp\"\ncategory = \"temp\"\n");
        assert!(message.contains("safe"), "{message}");
    }

    /// `companion` has no default either: a pattern without it is refused.
    #[test]
    fn companion_is_required() {
        let message =
            filenames_error("[[pattern]]\nglob = \"ab*\"\ncategory = \"temp\"\nsafe = true\n");
        assert!(message.contains("companion"), "{message}");
    }

    /// `describer` has no default: an exact name without it is refused, as a
    /// file name and as a directory name.
    #[test]
    fn describer_is_required() {
        for table in ["entry", "directory"] {
            let message = filenames_error(&format!(
                "[[{table}]]\nname = \"a\"\ncategory = \"temp\"\nsafe = true\n"
            ));
            assert!(message.contains("describer"), "{message}");
        }
        let tables = parse_filenames(
            "f.toml",
            &filenames_file(
                "[[entry]]\nname = \".DS_Store\"\ncategory = \"os-metadata\"\nsafe = true\ndescriber = true\n",
            ),
        )
        .expect("valid");
        assert!(tables.names[0].describer);
        assert!(!tables.names[0].companion);
    }

    /// A companion pattern and a describer must be safe: an unsafe one is
    /// never junk, so its flag could only mislead.
    #[test]
    fn conditional_rules_must_be_safe() {
        assert_eq!(check_flags(true, true, false), Ok(()));
        assert_eq!(check_flags(true, false, true), Ok(()));
        assert_eq!(check_flags(false, false, false), Ok(()));
        let message = filenames_error(
            "[[pattern]]\nglob = \"._*\"\ncategory = \"os-metadata\"\nsafe = false\ncompanion = true\nnote = \"Why.\"\n",
        );
        assert!(
            message.contains("a companion pattern must be safe"),
            "{message}"
        );
        let message = filenames_error(
            "[[directory]]\nname = \"x\"\ncategory = \"cache\"\nsafe = false\ndescriber = true\nnote = \"Why.\"\n",
        );
        assert!(message.contains("a describer must be safe"), "{message}");
    }

    /// A safe exact file name that an unsafe pattern or an unsafe extension
    /// also matches is refused; a safe one beside them, or an unsafe exact
    /// name, is not.
    #[test]
    fn shadowing_is_rejected() {
        let extensions = [record("lock", false), record("temp", true)];
        let patterns = [record("~$*", false), record("._*", true)];
        let message = check_shadowing("f.toml", &[record("x.LOCK", true)], &patterns, &extensions)
            .expect_err("rejected")
            .to_string();
        assert!(
            message.contains("the unsafe extension \"lock\""),
            "{message}"
        );
        let message = check_shadowing("f.toml", &[record("~$x", true)], &patterns, &extensions)
            .expect_err("rejected")
            .to_string();
        assert!(message.contains("the unsafe pattern \"~$*\""), "{message}");
        for name in ["x.temp", "._x", "plain"] {
            assert_eq!(
                check_shadowing("f.toml", &[record(name, true)], &patterns, &extensions),
                Ok(()),
                "{name}"
            );
        }
        assert_eq!(
            check_shadowing("f.toml", &[record("x.lock", false)], &patterns, &extensions),
            Ok(())
        );
        // parse runs the check over both files.
        let filenames = "[meta]\nschema = 5\nkind = \"filenames\"\n[[entry]]\nname = \"Cargo.lock\"\ncategory = \"lock\"\nsafe = true\ndescriber = false\n";
        let extensions = "[meta]\nschema = 5\nkind = \"extensions\"\n[[entry]]\next = \"lock\"\ncategory = \"lock\"\nsafe = false\noverridable = false\nnote = \"Why.\"\n";
        let message = parse(extensions, filenames)
            .expect_err("rejected")
            .to_string();
        assert!(
            message.starts_with("data/filenames.toml: [[entry]] \"Cargo.lock\" is safe"),
            "{message}"
        );
    }

    /// A safe exact directory name that an unsafe directory name equals, or
    /// an unsafe directory pattern matches, without regard to ASCII case is
    /// refused, the name before the pattern, in the words of the Python
    /// package; two unsafe names that differ only in case, a safe name that
    /// no unsafe rule matches, and an unsafe name matched by a pattern are
    /// not.
    #[test]
    fn directory_shadowing_is_rejected() {
        let directories = [
            record("$RECYCLE.BIN", false),
            record("$Recycle.Bin", false),
            record(".Trash", false),
            record("@eaDir", true),
        ];
        let patterns = [record(".Trash-*", false), record("@ea*", true)];
        assert_eq!(
            check_directory_shadowing("f.toml", &directories, &patterns),
            Ok(())
        );
        let shadowed = |name: &str| {
            let mut all = directories.to_vec();
            all.push(record(name, true));
            sort_by_key(&mut all);
            check_directory_shadowing("f.toml", &all, &patterns)
                .expect_err("rejected")
                .to_string()
        };
        assert_eq!(
            shadowed(".trash"),
            "f.toml: [[directory]] \".trash\" is safe, but the unsafe directory name \".Trash\" also matches it, without regard to ASCII case as every unsafe folder rule matches; an exact name decides alone, so it would make junk of one spelling of a folder that is unsafe in every other: mark the name unsafe, or remove it"
        );
        // Of two unsafe names that fold alike, the first bytewise.
        assert!(
            shadowed("$recycle.bin").contains("the unsafe directory name \"$RECYCLE.BIN\""),
            "{}",
            shadowed("$recycle.bin")
        );
        assert!(shadowed(".TRASH-1001").contains("the unsafe directory pattern \".Trash-*\""));
        // An exact name and a pattern both match: the name is reported.
        let mut both = vec![record(".Trash-x", false), record(".trash-X", true)];
        sort_by_key(&mut both);
        let message = check_directory_shadowing("f.toml", &both, &patterns)
            .expect_err("rejected")
            .to_string();
        assert!(
            message.contains("the unsafe directory name \".Trash-x\""),
            "{message}"
        );
        // A safe pattern (which the schema refuses) shadows nothing.
        let safe_only = [record("@eaDir", true)];
        assert_eq!(
            check_directory_shadowing("f.toml", &safe_only, &[record("@EA*", true)]),
            Ok(())
        );
        // parse_filenames runs the check on the file it reads.
        let message = filenames_error(&(directory(".Trash", false) + &directory(".trash", true)));
        assert!(
            message.starts_with(
                "f.toml: [[directory]] \".trash\" is safe, but the unsafe directory name \".Trash\""
            ),
            "{message}"
        );
        let message =
            filenames_error(&(directory(".trash-9", true) + &directory_pattern(".Trash-*", false)));
        assert!(
            message.contains("the unsafe directory pattern \".Trash-*\" also matches it"),
            "{message}"
        );
    }

    /// The index of the unsafe directory names for the look-up without
    /// regard to ASCII case holds the unsafe names alone, the first in the
    /// file of names that fold alike, sorted by the folded names.
    #[test]
    fn unsafe_directories_are_folded_in_the_order_of_the_file() {
        let tables = parse_filenames(
            "f.toml",
            &filenames_file(
                &(directory("b", false)
                    + &directory("$Recycle.Bin", false)
                    + &directory("@eaDir", true)
                    + &directory("$RECYCLE.BIN", false)
                    + &directory("A", false)),
            ),
        )
        .expect("valid");
        assert_eq!(tables.folded_unsafe_directories, ["$Recycle.Bin", "A", "b"]);
        // The other order in the file keeps the other spelling.
        let tables = parse_filenames(
            "f.toml",
            &filenames_file(
                &(directory("$RECYCLE.BIN", false) + &directory("$Recycle.Bin", false)),
            ),
        )
        .expect("valid");
        assert_eq!(tables.folded_unsafe_directories, ["$RECYCLE.BIN"]);
    }

    /// Directory patterns are parsed in the order of the file, with neither
    /// flag; a safe one is refused, as are the forms that a pattern for file
    /// names may not take, the flags of other tables and a missing `safe`.
    #[test]
    fn directory_patterns_are_checked() {
        let tables = parse_filenames(
            "f.toml",
            &filenames_file(
                &(directory_pattern(".Trash-*", false) + &directory_pattern("#snap*", false)),
            ),
        )
        .expect("valid");
        let keys: Vec<_> = tables
            .directory_patterns
            .iter()
            .map(|record| {
                (
                    record.key.as_str(),
                    record.safe,
                    record.companion,
                    record.describer,
                )
            })
            .collect();
        assert_eq!(
            keys,
            [
                (".Trash-*", false, false, false),
                ("#snap*", false, false, false)
            ]
        );
        assert_eq!(
            filenames_error(&directory_pattern(".Trash-*", true)),
            "f.toml: [[directory-pattern]] number 1 (\".Trash-*\"): a directory pattern must be unsafe (safe = false): a safe one would remove the folders it matches whole, by pattern, which is a separate decision for the project owner"
        );
        assert_eq!(check_unsafe_only(false), Ok(()));
        for (glob, expected) in [
            (
                ".Trash",
                "directory pattern \".Trash\" has no '*'; an exact name belongs in a [[directory]] table",
            ),
            ("a?*", "reserved"),
            ("ab**", "\"**\""),
            ("a*", "1 literal character"),
            ("a/*", "path separators"),
        ] {
            let message = filenames_error(&directory_pattern(glob, false));
            assert!(message.contains(expected), "{glob:?}: {message}");
            assert!(
                message.starts_with("f.toml: [[directory-pattern]] number 1 "),
                "{message}"
            );
        }
        // The key is checked before the rule is found to be safe.
        let message = filenames_error(&directory_pattern("x", true));
        assert!(message.contains("has no '*'"), "{message}");
        for flag in ["companion = false\n", "describer = false\n"] {
            let message = filenames_error(&(directory_pattern("ab*", false) + flag));
            assert!(message.contains("unknown field"), "{message}");
        }
        let message = filenames_error(
            "[[directory-pattern]]\nglob = \"ab*\"\ncategory = \"temp\"\nnote = \"Why.\"\n",
        );
        assert!(message.contains("missing field `safe`"), "{message}");
        let message = filenames_error(
            "[[directory-pattern]]\nglob = \"ab*\"\ncategory = \"temp\"\nsafe = false\n",
        );
        assert!(
            message.contains("must explain why in its note"),
            "{message}"
        );
        let twice = directory_pattern("ab*", false) + &directory_pattern("ab*", false);
        assert!(
            filenames_error(&twice).contains("[[directory-pattern]] \"ab*\" occurs more than once")
        );
        assert_eq!(check_directory_pattern(".Trash-*"), Ok(()));
    }

    /// `overridable` is required on every unsafe file rule (an extension, an
    /// exact file name, a pattern), refused on a safe rule and on every
    /// folder rule, safe or not, in the words of the Python package; the
    /// flags are checked before it, and its value is kept as written.
    #[test]
    fn overridable_is_checked() {
        let place = |table: &str, key: &str| format!("[[{table}]] number 1 ({key:?}): ");
        // Required on an unsafe file rule, of every table of file rules.
        assert_eq!(
            extensions_error(
                "[[entry]]\next = \"bak\"\ncategory = \"backup\"\nsafe = false\nnote = \"Why.\"\n"
            ),
            format!("x.toml: {}{OVERRIDABLE_MISSING}", place("entry", "bak"))
        );
        for (table, key, text) in [
            (
                "entry",
                ".swp",
                "[[entry]]\nname = \".swp\"\ncategory = \"temp\"\nsafe = false\ndescriber = false\nnote = \"Why.\"\n",
            ),
            (
                "pattern",
                "*.*~",
                "[[pattern]]\nglob = \"*.*~\"\ncategory = \"backup\"\nsafe = false\ncompanion = false\nnote = \"Why.\"\n",
            ),
        ] {
            assert_eq!(
                filenames_error(text),
                format!("f.toml: {}{OVERRIDABLE_MISSING}", place(table, key))
            );
        }
        // Refused on a safe rule, whatever its value.
        for value in ["true", "false"] {
            assert_eq!(
                extensions_error(&format!(
                    "[[entry]]\next = \"temp\"\ncategory = \"temp\"\nsafe = true\noverridable = {value}\n"
                )),
                format!("x.toml: {}{OVERRIDABLE_ON_SAFE}", place("entry", "temp"))
            );
            assert_eq!(
                filenames_error(&format!(
                    "[[pattern]]\nglob = \"ab*\"\ncategory = \"temp\"\nsafe = true\ncompanion = false\noverridable = {value}\n"
                )),
                format!("f.toml: {}{OVERRIDABLE_ON_SAFE}", place("pattern", "ab*"))
            );
            assert_eq!(
                filenames_error(&format!(
                    "[[entry]]\nname = \"a\"\ncategory = \"temp\"\nsafe = true\ndescriber = false\noverridable = {value}\n"
                )),
                format!("f.toml: {}{OVERRIDABLE_ON_SAFE}", place("entry", "a"))
            );
        }
        // Refused on every folder rule, safe or not: folders are never
        // overridable.
        for value in ["true", "false"] {
            for safe in [true, false] {
                let text = directory(".x", safe) + &format!("overridable = {value}\n");
                assert_eq!(
                    filenames_error(&text),
                    format!(
                        "f.toml: {}{OVERRIDABLE_ON_FOLDER}",
                        place("directory", ".x")
                    )
                );
            }
            let text = directory_pattern(".x-*", false) + &format!("overridable = {value}\n");
            assert_eq!(
                filenames_error(&text),
                format!(
                    "f.toml: {}{OVERRIDABLE_ON_FOLDER}",
                    place("directory-pattern", ".x-*")
                )
            );
        }
        // The flags come first: an unsafe describer is refused as such.
        let message = filenames_error(
            "[[directory]]\nname = \"x\"\ncategory = \"cache\"\nsafe = false\ndescriber = true\noverridable = true\nnote = \"Why.\"\n",
        );
        assert!(message.contains("a describer must be safe"), "{message}");
        // A value that is not a boolean is refused by the parser.
        let message = extensions_error(
            "[[entry]]\next = \"bak\"\ncategory = \"backup\"\nsafe = false\noverridable = \"yes\"\nnote = \"Why.\"\n",
        );
        assert!(message.contains("overridable"), "{message}");
        // Kept as written on the unsafe file rules of both tables.
        let tables = parse_filenames(
            "f.toml",
            &filenames_file(
                "[[entry]]\nname = \".swp\"\ncategory = \"temp\"\nsafe = false\ndescriber = false\noverridable = false\nnote = \"Why.\"\n\
                 [[pattern]]\nglob = \"*.*~\"\ncategory = \"backup\"\nsafe = false\ncompanion = false\noverridable = true\nnote = \"Why.\"\n",
            ),
        )
        .expect("valid");
        assert_eq!(tables.names[0].overridable, Some(false));
        assert_eq!(tables.patterns[0].overridable, Some(true));
        // The check alone, every case.
        for (form, safe, overridable, expected) in [
            (Form::File, false, Some(true), Ok(())),
            (Form::File, false, Some(false), Ok(())),
            (Form::File, false, None, Err(OVERRIDABLE_MISSING)),
            (Form::File, true, None, Ok(())),
            (Form::File, true, Some(false), Err(OVERRIDABLE_ON_SAFE)),
            (Form::Folder, false, None, Ok(())),
            (Form::Folder, true, None, Ok(())),
            (Form::Folder, false, Some(false), Err(OVERRIDABLE_ON_FOLDER)),
            (Form::Folder, true, Some(true), Err(OVERRIDABLE_ON_FOLDER)),
        ] {
            assert_eq!(
                check_overridable(form, safe, overridable),
                expected.map_err(str::to_owned),
                "{form:?} {safe} {overridable:?}"
            );
        }
    }

    /// `protected-on` is allowed on a companion and on a describer, file or
    /// folder, with the one value "macos", and kept as written and rendered;
    /// it is refused on every other rule of every table, in the words of
    /// the Python package, and so is any other value; it is checked last.
    #[test]
    fn protected_on_is_checked() {
        let tables = parse_filenames(
            "f.toml",
            &filenames_file(
                "[[entry]]\nname = \".DS_Store\"\ncategory = \"os-metadata\"\nsafe = true\ndescriber = true\nprotected-on = \"macos\"\n\
                 [[directory]]\nname = \"@eaDir\"\ncategory = \"os-metadata\"\nsafe = true\ndescriber = true\nprotected-on = \"macos\"\n\
                 [[pattern]]\nglob = \"._*\"\ncategory = \"os-metadata\"\nsafe = true\ncompanion = true\nprotected-on = \"macos\"\n",
            ),
        )
        .expect("valid");
        for record in [
            &tables.names[0],
            &tables.directories[0],
            &tables.patterns[0],
        ] {
            assert_eq!(
                record.protected_on.as_deref(),
                Some("macos"),
                "{}",
                record.key
            );
        }
        let output = render(&Tables {
            extensions: Vec::new(),
            filenames: tables.names,
            directories: tables.directories,
            patterns: tables.patterns,
            directory_patterns: Vec::new(),
            folded_unsafe_directories: Vec::new(),
        });
        assert!(
            output.contains("describer: true, overridable: false, protected_on: Some(Platform::MacOs), junk_after_hours: None, overridable_after_hours: None, fork_check: None, note: None }"),
            "{output}"
        );
        // Refused on a rule that is neither a companion nor a describer.
        let place = |table: &str, key: &str| format!("[[{table}]] number 1 ({key:?}): ");
        assert_eq!(
            extensions_error(
                "[[entry]]\next = \"temp\"\ncategory = \"temp\"\nsafe = true\nprotected-on = \"macos\"\n"
            ),
            format!("x.toml: {}{PROTECTED_ON_MISPLACED}", place("entry", "temp"))
        );
        for (table, key, text) in [
            (
                "entry",
                "Thumbs.db",
                "[[entry]]\nname = \"Thumbs.db\"\ncategory = \"cache\"\nsafe = true\ndescriber = false\nprotected-on = \"macos\"\n",
            ),
            (
                "directory",
                "__pycache__",
                "[[directory]]\nname = \"__pycache__\"\ncategory = \"cache\"\nsafe = true\ndescriber = false\nprotected-on = \"macos\"\n",
            ),
            (
                "pattern",
                "*.!ut",
                "[[pattern]]\nglob = \"*.!ut\"\ncategory = \"download\"\nsafe = true\ncompanion = false\nprotected-on = \"macos\"\n",
            ),
        ] {
            assert_eq!(
                filenames_error(text),
                format!("f.toml: {}{PROTECTED_ON_MISPLACED}", place(table, key))
            );
        }
        let text = directory_pattern(".x-*", false) + "protected-on = \"macos\"\n";
        assert_eq!(
            filenames_error(&text),
            format!(
                "f.toml: {}{PROTECTED_ON_MISPLACED}",
                place("directory-pattern", ".x-*")
            )
        );
        // Refused with any other value, in its own words.
        for value in ["linux", "darwin", "MacOS", ""] {
            let text = format!(
                "[[pattern]]\nglob = \"._*\"\ncategory = \"os-metadata\"\nsafe = true\ncompanion = true\nprotected-on = {value:?}\n"
            );
            assert_eq!(
                filenames_error(&text),
                format!(
                    "f.toml: {}protected-on = {value:?} names no platform that this schema knows: the only value is \"macos\"",
                    place("pattern", "._*")
                )
            );
        }
        // Checked last: an unsafe rule without overridable is refused for that.
        let message = filenames_error(
            "[[entry]]\nname = \"x\"\ncategory = \"temp\"\nsafe = false\ndescriber = false\nprotected-on = \"macos\"\nnote = \"Why.\"\n",
        );
        assert!(message.ends_with(OVERRIDABLE_MISSING), "{message}");
        // The check alone.
        assert_eq!(check_protected_on(false, false, None), Ok(()));
        assert_eq!(check_protected_on(true, false, Some("macos")), Ok(()));
        assert_eq!(check_protected_on(false, true, Some("macos")), Ok(()));
        assert_eq!(
            check_protected_on(false, false, Some("macos")),
            Err(PROTECTED_ON_MISPLACED.to_owned())
        );
        assert_eq!(platform_expression(None), "None");
        assert_eq!(platform_expression(Some("macos")), "Some(Platform::MacOs)");
    }

    /// The keys of age are allowed on an unsafe file rule that is not
    /// overridable, of every table of file rules, kept and rendered; each is
    /// refused on a folder rule, a safe rule and an overridable rule, and
    /// with a value that is not positive, in the words of the Python
    /// package; with both, the unsafe option may only shorten the wait.
    #[test]
    fn ages_are_checked() {
        let unsafe_extension = |extra: &str| {
            format!(
                "[[entry]]\next = \"tmp\"\ncategory = \"temp\"\nsafe = false\noverridable = false\n{extra}note = \"Why.\"\n"
            )
        };
        let records = parse_extensions(
            "x.toml",
            &extensions_file(&unsafe_extension(
                "junk-after-hours = 720\noverridable-after-hours = 48\n",
            )),
        )
        .expect("valid");
        assert_eq!(
            (
                records[0].junk_after_hours,
                records[0].overridable_after_hours
            ),
            (Some(720), Some(48))
        );
        let output = render(&Tables {
            extensions: records,
            filenames: Vec::new(),
            directories: Vec::new(),
            patterns: Vec::new(),
            directory_patterns: Vec::new(),
            folded_unsafe_directories: Vec::new(),
        });
        assert!(
            output.contains("junk_after_hours: Some(720), overridable_after_hours: Some(48),"),
            "{output}"
        );
        // Either key alone, on the exact names and patterns too.
        for extra in ["junk-after-hours = 1\n", "overridable-after-hours = 1\n"] {
            assert!(parse_extensions("x.toml", &extensions_file(&unsafe_extension(extra))).is_ok());
            let tables = parse_filenames(
                "f.toml",
                &filenames_file(&format!(
                    "[[entry]]\nname = \"x\"\ncategory = \"temp\"\nsafe = false\ndescriber = false\noverridable = false\n{extra}note = \"Why.\"\n\
                     [[pattern]]\nglob = \"xy*\"\ncategory = \"temp\"\nsafe = false\ncompanion = false\noverridable = false\n{extra}note = \"Why.\"\n"
                )),
            )
            .expect("valid");
            assert_eq!(tables.names.len() + tables.patterns.len(), 2);
        }
    }

    /// Each key of age is refused on a folder rule, a safe rule and an
    /// overridable rule, and with a value that is not positive, in the words
    /// of the Python package; with both, the unsafe option may only shorten
    /// the wait; they are checked after `overridable`.
    #[test]
    fn ages_are_refused_where_they_do_not_belong() {
        let unsafe_extension = |extra: &str| {
            format!(
                "[[entry]]\next = \"tmp\"\ncategory = \"temp\"\nsafe = false\noverridable = false\n{extra}note = \"Why.\"\n"
            )
        };
        let place = |table: &str, key: &str| format!("[[{table}]] number 1 ({key:?}): ");
        for key in AGE_KEYS {
            // A folder rule, safe or not, exact or a pattern.
            for safe in [true, false] {
                let text = directory(".x", safe) + &format!("{key} = 1\n");
                assert_eq!(
                    filenames_error(&text),
                    format!(
                        "f.toml: {}{key} is never on a folder rule: no folder is judged by its age, so drop the key",
                        place("directory", ".x")
                    )
                );
            }
            let text = directory_pattern(".x-*", false) + &format!("{key} = 1\n");
            assert!(filenames_error(&text).ends_with(&format!(
                "{key} is never on a folder rule: no folder is judged by its age, so drop the key"
            )));
            // A safe rule.
            assert_eq!(
                extensions_error(&format!(
                    "[[entry]]\next = \"temp\"\ncategory = \"temp\"\nsafe = true\n{key} = 1\n"
                )),
                format!(
                    "x.toml: {}{key} belongs to unsafe file rules only: a safe rule is junk at any age, so drop the key",
                    place("entry", "temp")
                )
            );
            // An overridable rule.
            assert_eq!(
                extensions_error(&format!(
                    "[[entry]]\next = \"bak\"\ncategory = \"backup\"\nsafe = false\noverridable = true\n{key} = 1\nnote = \"Why.\"\n"
                )),
                format!(
                    "x.toml: {}{key} belongs to rules that are not overridable: an overridable rule is junk with the unsafe option at any age, so drop the key",
                    place("entry", "bak")
                )
            );
            // A value that is not positive.
            for hours in [0, -1] {
                assert_eq!(
                    extensions_error(&unsafe_extension(&format!("{key} = {hours}\n"))),
                    format!(
                        "x.toml: {}{key} = {hours} must be a positive number of hours",
                        place("entry", "tmp")
                    )
                );
            }
        }
        // The unsafe option may only shorten the wait.
        for (junk, allowed) in [(48, 48), (48, 720)] {
            assert_eq!(
                extensions_error(&unsafe_extension(&format!(
                    "junk-after-hours = {junk}\noverridable-after-hours = {allowed}\n"
                ))),
                format!(
                    "x.toml: {}overridable-after-hours = {allowed} must be smaller than junk-after-hours = {junk}: the unsafe option may only shorten the wait",
                    place("entry", "tmp")
                )
            );
        }
        // A value that is no whole number is refused by the parser.
        let message = extensions_error(&unsafe_extension("junk-after-hours = 1.5\n"));
        assert!(message.contains("junk-after-hours"), "{message}");
        // Checked after overridable, before protected-on.
        let message = extensions_error(
            "[[entry]]\next = \"tmp\"\ncategory = \"temp\"\nsafe = false\njunk-after-hours = 1\nnote = \"Why.\"\n",
        );
        assert!(message.ends_with(OVERRIDABLE_MISSING), "{message}");
        assert_eq!(hours_expression(None), "None");
        assert_eq!(hours_expression(Some(48)), "Some(48)");
    }

    /// `fork-check` is allowed on a companion rule that names
    /// `protected-on`, with the one value "appledouble", kept and rendered;
    /// it is refused on a companion without `protected-on`, on a describer
    /// and on every other rule, and with any other value, in the words of
    /// the Python package; it is checked last.
    #[test]
    fn fork_check_is_checked() {
        let companion = |extra: &str| {
            format!(
                "[[pattern]]\nglob = \"._*\"\ncategory = \"os-metadata\"\nsafe = true\ncompanion = true\n{extra}"
            )
        };
        let tables = parse_filenames(
            "f.toml",
            &filenames_file(&companion(
                "protected-on = \"macos\"\nfork-check = \"appledouble\"\n",
            )),
        )
        .expect("valid");
        assert_eq!(
            tables.patterns[0].fork_check.as_deref(),
            Some("appledouble")
        );
        let output = render(&Tables {
            extensions: Vec::new(),
            filenames: Vec::new(),
            directories: Vec::new(),
            patterns: tables.patterns,
            directory_patterns: Vec::new(),
            folded_unsafe_directories: Vec::new(),
        });
        assert!(
            output.contains("fork_check: Some(ForkCheck::AppleDouble), note: None }"),
            "{output}"
        );
        let place = |table: &str, key: &str| format!("[[{table}]] number 1 ({key:?}): ");
        // A companion without protected-on, a describer with it, a plain
        // pattern, an exact name, a folder, a folder pattern, an extension.
        assert_eq!(
            filenames_error(&companion("fork-check = \"appledouble\"\n")),
            format!("f.toml: {}{FORK_CHECK_MISPLACED}", place("pattern", "._*"))
        );
        for (table, key, text) in [
            (
                "entry",
                ".DS_Store",
                "[[entry]]\nname = \".DS_Store\"\ncategory = \"os-metadata\"\nsafe = true\ndescriber = true\nprotected-on = \"macos\"\nfork-check = \"appledouble\"\n",
            ),
            (
                "pattern",
                "ab*",
                "[[pattern]]\nglob = \"ab*\"\ncategory = \"temp\"\nsafe = true\ncompanion = false\nfork-check = \"appledouble\"\n",
            ),
            (
                "directory",
                "x",
                "[[directory]]\nname = \"x\"\ncategory = \"cache\"\nsafe = true\ndescriber = false\nfork-check = \"appledouble\"\n",
            ),
        ] {
            assert_eq!(
                filenames_error(text),
                format!("f.toml: {}{FORK_CHECK_MISPLACED}", place(table, key))
            );
        }
        let text = directory_pattern(".x-*", false) + "fork-check = \"appledouble\"\n";
        assert!(filenames_error(&text).ends_with(FORK_CHECK_MISPLACED));
        assert!(
            extensions_error(
                "[[entry]]\next = \"temp\"\ncategory = \"temp\"\nsafe = true\nfork-check = \"appledouble\"\n"
            )
            .ends_with(FORK_CHECK_MISPLACED)
        );
        // Any other value, in its own words.
        for value in ["applesingle", "AppleDouble", ""] {
            assert_eq!(
                filenames_error(&companion(&format!(
                    "protected-on = \"macos\"\nfork-check = {value:?}\n"
                ))),
                format!(
                    "f.toml: {}fork-check = {value:?} names no format that this schema knows: the only value is \"appledouble\"",
                    place("pattern", "._*")
                )
            );
        }
        // Checked after protected-on.
        let message = filenames_error(&companion("protected-on = \"linux\"\nfork-check = \"x\"\n"));
        assert!(message.contains("protected-on = \"linux\""), "{message}");
        assert_eq!(fork_expression(None), "None");
        assert_eq!(
            fork_expression(Some("appledouble")),
            "Some(ForkCheck::AppleDouble)"
        );
    }

    /// Unknown keys, such as a misspelt `safe`, are errors.
    #[test]
    fn unknown_keys_are_rejected() {
        let message = extensions_error(
            "[[entry]]\next = \"tmp\"\ncategory = \"temp\"\nsafe = true\nsaef = false\n",
        );
        assert!(message.contains("saef"), "{message}");
        let top = parse_extensions("x.toml", &extensions_file("[extra]\nkey = 1\n"))
            .expect_err("rejected")
            .to_string();
        assert!(top.contains("extra"), "{top}");
        // A companion flag on an exact name is unknown there.
        let message = filenames_error(
            "[[entry]]\nname = \"a\"\ncategory = \"temp\"\nsafe = true\ndescriber = false\ncompanion = true\n",
        );
        assert!(message.contains("companion"), "{message}");
    }

    /// Every malformed extension is rejected with a precise reason.
    #[test]
    fn extensions_are_checked() {
        for (ext, expected) in [
            ("", "1 to 32 characters"),
            ("abcdefghijklmnopqrstuvwxyz0123456", "1 to 32 characters"),
            ("Tmp", "must start with a lower-case letter or a digit"),
            ("-x", "must start with a lower-case letter or a digit"),
            ("t.mp", "contains '.'"),
            ("tMp", "contains 'M'"),
            ("t p", "contains ' '"),
        ] {
            let message = check_extension(ext).expect_err("rejected");
            assert!(message.contains(expected), "{ext:?}: {message}");
        }
        for ext in ["tmp", "db-wal", "rsc_tmp", "m_p", "7z", "cache-3"] {
            assert_eq!(check_extension(ext), Ok(()), "{ext:?}");
        }
    }

    /// File and directory names may not hold separators or control
    /// characters, and may not be the directory links "." and "..".
    #[test]
    fn exact_names_are_checked() {
        for check in [check_filename, check_directory] {
            for (name, expected) in [
                ("", "1 to 255 bytes"),
                ("a/b", "path separators"),
                ("a\\b", "path separators"),
                ("a\u{0}b", "control characters"),
                ("a\nb", "control characters"),
                (".", "directory link"),
                ("..", "directory link"),
            ] {
                let message = check(name).expect_err("rejected");
                assert!(message.contains(expected), "{name:?}: {message}");
            }
            assert!(check(&"x".repeat(256)).is_err());
            assert_eq!(check(".DS_Store"), Ok(()));
            assert_eq!(check("@eaDir"), Ok(()));
            assert_eq!(check(&"x".repeat(255)), Ok(()));
        }
        assert!(
            check_directory("..")
                .expect_err("rejected")
                .starts_with("directory name")
        );
    }

    /// Patterns need a '*', may not use reserved characters or "**", and
    /// must be specific enough.
    #[test]
    fn patterns_are_checked() {
        for (glob, expected) in [
            ("abc", "has no '*'"),
            ("a?*", "reserved"),
            ("[a]*", "reserved"),
            ("ab]*", "reserved"),
            ("ab**", "\"**\""),
            ("a*", "1 literal character"),
            ("*", "0 literal character"),
            ("a/*", "path separators"),
        ] {
            let message = check_pattern(glob).expect_err("rejected");
            assert!(message.contains(expected), "{glob:?}: {message}");
        }
        for glob in ["~$*", ".#*", "*.swp", ".*.swp", ".~lock.*", ".nfs*", "._*"] {
            assert_eq!(check_pattern(glob), Ok(()), "{glob:?}");
        }
    }

    /// A companion pattern must be a prefix and a final '*'; the form is
    /// checked only when the flag is set.
    #[test]
    fn companion_patterns_are_checked() {
        for glob in ["*.x", "._*x", "._*.*", "a*b"] {
            let message = check_companion(glob).expect_err("rejected");
            assert!(
                message.contains("single '*' at its end"),
                "{glob:?}: {message}"
            );
        }
        assert_eq!(check_companion("._*"), Ok(()));
        let message = filenames_error(&pattern("*.x", true));
        assert!(message.contains("companion pattern"), "{message}");
        let tables = parse_filenames(
            "f.toml",
            &filenames_file(&(pattern("*.x", false) + &pattern("._*", true))),
        )
        .expect("valid");
        let flags: Vec<_> = tables
            .patterns
            .iter()
            .map(|record| record.companion)
            .collect();
        assert_eq!(flags, [false, true]);
    }

    /// Categories must be known; notes are required for unsafe rules and
    /// must be one tidy line of bounded length.
    #[test]
    fn common_fields_are_checked() {
        for category in CATEGORIES {
            assert_eq!(check_common(category, true, None), Ok(()));
        }
        assert!(
            check_common("junk", true, None)
                .expect_err("rejected")
                .contains("not one of")
        );
        assert!(
            check_common("temp", false, None)
                .expect_err("rejected")
                .contains("must explain why")
        );
        assert_eq!(check_common("temp", false, Some("Why.")), Ok(()));
        assert!(
            check_common("temp", true, Some("  "))
                .expect_err("rejected")
                .contains("empty")
        );
        assert!(
            check_common("temp", true, Some(" x"))
                .expect_err("rejected")
                .contains("white space")
        );
        assert!(
            check_common("temp", true, Some("a\tb"))
                .expect_err("rejected")
                .contains("control")
        );
        let long = "x".repeat(MAX_NOTE_LEN + 1);
        assert!(
            check_common("temp", true, Some(&long))
                .expect_err("rejected")
                .contains("longer")
        );
        assert_eq!(
            check_common("temp", true, Some(&"x".repeat(MAX_NOTE_LEN))),
            Ok(())
        );
    }

    /// An error names the table, the position and the key of the entry.
    #[test]
    fn errors_locate_the_entry() {
        let message = extensions_error(
            "[[entry]]\next = \"tmp\"\ncategory = \"temp\"\nsafe = true\n\
             [[entry]]\next = \"BAK\"\ncategory = \"backup\"\nsafe = true\n",
        );
        assert!(
            message.starts_with("x.toml: [[entry]] number 2 (\"BAK\"): "),
            "{message}"
        );
        let message = filenames_error(&pattern("x", false));
        assert!(
            message.starts_with("f.toml: [[pattern]] number 1 (\"x\"): "),
            "{message}"
        );
        let message = filenames_error(
            "[[entry]]\nname = \"..\"\ncategory = \"lock\"\nsafe = true\ndescriber = false\n",
        );
        assert!(message.contains("[[entry]] number 1"), "{message}");
        let message = filenames_error(
            "[[directory]]\nname = \"a/b\"\ncategory = \"cache\"\nsafe = true\ndescriber = false\n",
        );
        assert!(message.contains("[[directory]] number 1"), "{message}");
    }

    /// Duplicate keys are rejected in every table.
    #[test]
    fn duplicates_are_rejected() {
        let entry = "[[entry]]\next = \"tmp\"\ncategory = \"temp\"\nsafe = true\n";
        let message = extensions_error(&format!("{entry}{entry}"));
        assert!(message.contains("occurs more than once"), "{message}");
        for table in ["entry", "directory"] {
            let entry = format!(
                "[[{table}]]\nname = \"a\"\ncategory = \"temp\"\nsafe = true\ndescriber = false\n"
            );
            let message = filenames_error(&format!("{entry}{entry}"));
            assert!(
                message.contains(&format!("[[{table}]] \"a\" occurs more than once")),
                "{message}"
            );
        }
        let message = filenames_error(&(pattern("ab*", false) + &pattern("ab*", false)));
        assert!(
            message.contains("[[pattern]] \"ab*\" occurs more than once"),
            "{message}"
        );
    }

    /// Names and directories are sorted bytewise; patterns keep their file
    /// order; the same name may be both a file rule and a directory rule.
    #[test]
    fn filenames_parse_in_order() {
        let tables = parse_filenames(
            "f.toml",
            &filenames_file(
                &("[[entry]]\nname = \"b\"\ncategory = \"cache\"\nsafe = true\ndescriber = false\n\
                   [[entry]]\nname = \"B\"\ncategory = \"cache\"\nsafe = true\ndescriber = false\n\
                   [[directory]]\nname = \"b\"\ncategory = \"cache\"\nsafe = true\ndescriber = false\n\
                   [[directory]]\nname = \"@eaDir\"\ncategory = \"cache\"\nsafe = true\ndescriber = false\n"
                    .to_owned()
                    + &pattern("zz*", false)
                    + &pattern("aa*", false)),
            ),
        )
        .expect("valid");
        let keys = |records: &[Record]| {
            records
                .iter()
                .map(|record| record.key.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(keys(&tables.names), ["B", "b"]);
        assert_eq!(keys(&tables.directories), ["@eaDir", "b"]);
        assert_eq!(keys(&tables.patterns), ["zz*", "aa*"]);
    }

    /// Every category maps to its enum variant.
    #[test]
    fn categories_map_to_variants() {
        let variants: Vec<_> = CATEGORIES
            .iter()
            .map(|category| category_variant(category))
            .collect();
        assert_eq!(
            variants,
            [
                "Temp",
                "Backup",
                "Cache",
                "Lock",
                "Crash",
                "OsMetadata",
                "Download",
                "BuildArtifact"
            ]
        );
    }

    /// The code generated from the real data files is exactly the code the
    /// build compiled into the crate, so the build script and this module
    /// cannot drift apart.
    #[test]
    fn rendering_the_real_data_reproduces_the_build_output() {
        let tables = parse(
            include_str!("../data/extensions.toml"),
            include_str!("../data/filenames.toml"),
        )
        .expect("the canonical data is valid");
        let generated = include_str!(concat!(env!("OUT_DIR"), "/junk_data.rs"));
        assert_eq!(render(&tables), generated);
    }

    /// Rendering an empty set of tables produces empty arrays and a zero
    /// longest extension.
    #[test]
    fn rendering_empty_tables() {
        let output = render(&Tables {
            extensions: Vec::new(),
            filenames: Vec::new(),
            directories: Vec::new(),
            patterns: Vec::new(),
            directory_patterns: Vec::new(),
            folded_unsafe_directories: Vec::new(),
        });
        assert!(output.contains("pub(crate) static EXTENSIONS: [Rule; 0] = [\n];"));
        assert!(output.contains("pub(crate) static DIRECTORIES: [Rule; 0] = [\n];"));
        assert!(output.contains("pub(crate) static DIRECTORY_PATTERNS: [Rule; 0] = [\n];"));
        assert!(output.contains("pub(crate) static FOLDED_UNSAFE_DIRECTORIES: [&Rule; 0] = [\n];"));
        assert!(output.contains("LONGEST_EXTENSION: usize = 0;"));
    }

    /// The index of the unsafe directory names is rendered as references
    /// to the rules of the sorted directory table, in the order of the
    /// index, and a directory pattern as a rule of its own kind.
    #[test]
    fn rendering_the_folded_index_and_directory_patterns() {
        let tables = parse(
            &extensions_file(""),
            &filenames_file(
                &(directory("b", false)
                    + &directory("$RECYCLE.BIN", false)
                    + &directory("$Recycle.Bin", false)
                    + &directory("@eaDir", true)
                    + &directory_pattern(".Trash-*", false)),
            ),
        )
        .expect("valid");
        let output = render(&tables);
        // Sorted bytewise: $RECYCLE.BIN (0), $Recycle.Bin (1), @eaDir (2),
        // b (3); the index holds $RECYCLE.BIN, the first in the file, then b.
        assert!(
            output.contains(
                "pub(crate) static FOLDED_UNSAFE_DIRECTORIES: [&Rule; 2] = [\n    &DIRECTORIES[0],\n    &DIRECTORIES[3],\n];"
            ),
            "{output}"
        );
        assert!(
            output.contains("Rule { kind: RuleKind::DirectoryPattern, key: \".Trash-*\""),
            "{output}"
        );
        // Every rule says whether it is overridable, and only an unsafe file
        // rule marked so is.
        assert!(!output.contains("overridable: true"), "{output}");
        let tables = parse(
            &extensions_file(
                "[[entry]]\next = \"bak\"\ncategory = \"backup\"\nsafe = false\noverridable = true\nnote = \"Why.\"\n",
            ),
            &filenames_file(""),
        )
        .expect("valid");
        assert!(
            render(&tables).contains(
                "Rule { kind: RuleKind::Extension, key: \"bak\", category: Category::Backup, safe: false, companion: false, describer: false, overridable: true, protected_on: None, junk_after_hours: None, overridable_after_hours: None, fork_check: None, note: Some(\"Why.\") },"
            ),
            "{}",
            render(&tables)
        );
    }

    /// Errors print as "file: message".
    #[test]
    fn schema_errors_display_their_file() {
        let failure = error("a.toml", "broken");
        assert_eq!(failure.to_string(), "a.toml: broken");
        let source: &dyn std::error::Error = &failure;
        assert!(source.source().is_none());
    }
}
