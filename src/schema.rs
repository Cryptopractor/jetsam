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
//! The Python package enforces the same rules in `junk_cleaner._data`.
//!
//! # Schema, version 1
//!
//! Both data files start with a `[meta]` table holding `schema = 1` and a
//! `kind` naming the file (`"extensions"` or `"filenames"`), so that a file
//! of one kind can never be read as the other.
//!
//! `data/extensions.toml` holds `[[entry]]` tables with these keys:
//!
//! | Key        | Type    | Rule                                                      |
//! |------------|---------|-----------------------------------------------------------|
//! | `ext`      | string  | 1 to 32 characters from `a-z`, `0-9`, `-` and `_`, starting with a letter or digit |
//! | `category` | string  | one of [`CATEGORIES`]                                     |
//! | `safe`     | boolean | required                                                  |
//! | `note`     | string  | optional when `safe = true`, required when `safe = false` |
//!
//! `data/filenames.toml` holds `[[entry]]` tables keyed by `name` (an exact,
//! case-sensitive file name) and `[[pattern]]` tables keyed by `glob` (a
//! case-sensitive pattern in which `*` stands for any run of characters,
//! including none). The other keys are as above.

use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;

/// The only schema version this code understands.
pub(crate) const SCHEMA_VERSION: i64 = 1;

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

/// The longest file name or pattern accepted, in bytes (the usual limit of
/// a file name on the file systems in common use).
pub(crate) const MAX_NAME_LEN: usize = 255;

/// The longest note accepted, in characters.
pub(crate) const MAX_NOTE_LEN: usize = 300;

/// The fewest literal (non-`*`) characters a pattern must hold, so that no
/// pattern can be broad enough to match almost every name.
pub(crate) const MIN_PATTERN_LITERALS: usize = 2;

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
        write!(formatter, "{}: {}", self.file, self.message)
    }
}

impl std::error::Error for SchemaError {}

/// One validated rule, owned, ready to be turned into code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    /// The extension, file name or pattern that the rule matches.
    pub(crate) key: String,
    /// The category, one of [`CATEGORIES`].
    pub(crate) category: String,
    /// Whether a file matching the rule may be deleted automatically.
    pub(crate) safe: bool,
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
    /// The pattern rules, in the order of the data file (the order decides
    /// which of two equally specific matches is reported).
    pub(crate) patterns: Vec<Record>,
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
    /// The optional note.
    note: Option<String>,
}

/// An `[[entry]]` of `data/filenames.toml`, as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFilename {
    /// The exact file name.
    name: String,
    /// The category.
    category: String,
    /// Whether deletion is safe.
    safe: bool,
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
    /// The optional note.
    note: Option<String>,
}

/// The whole of `data/extensions.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtensionsFile {
    /// The `[meta]` table.
    meta: Meta,
    /// The `[[entry]]` tables.
    #[serde(default)]
    entry: Vec<RawExtension>,
}

/// The whole of `data/filenames.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilenamesFile {
    /// The `[meta]` table.
    meta: Meta,
    /// The `[[entry]]` tables.
    #[serde(default)]
    entry: Vec<RawFilename>,
    /// The `[[pattern]]` tables.
    #[serde(default)]
    pattern: Vec<RawPattern>,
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
    if meta.schema != SCHEMA_VERSION {
        return Err(error(
            file,
            format!(
                "[meta] schema = {} is not supported; this build understands schema {SCHEMA_VERSION} only",
                meta.schema
            ),
        ));
    }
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

/// Checks the characters shared by file names and patterns: no path
/// separator of any platform, no NUL and no other control character.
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

/// Checks an exact file name.
pub(crate) fn check_filename(name: &str) -> Result<(), String> {
    check_name_characters("file name", name)?;
    if name == "." || name == ".." {
        return Err(format!(
            "file name {name:?} names a directory link, not a file"
        ));
    }
    Ok(())
}

/// Checks a pattern: at least one `*`, no reserved characters, no `**`,
/// and enough literal characters to be specific.
pub(crate) fn check_pattern(glob: &str) -> Result<(), String> {
    check_name_characters("pattern", glob)?;
    if !glob.contains('*') {
        return Err(format!(
            "pattern {glob:?} has no '*'; an exact name belongs in an [[entry]] table"
        ));
    }
    if let Some(bad) = glob
        .chars()
        .find(|character| matches!(character, '?' | '[' | ']'))
    {
        return Err(format!(
            "pattern {glob:?} contains {bad:?}, which is reserved for a later schema"
        ));
    }
    if glob.contains("**") {
        return Err(format!(
            "pattern {glob:?} contains \"**\"; write a single '*'"
        ));
    }
    let literals = glob.chars().filter(|&character| character != '*').count();
    if literals < MIN_PATTERN_LITERALS {
        return Err(format!(
            "pattern {glob:?} has {literals} literal character(s); at least {MIN_PATTERN_LITERALS} are required"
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

impl From<RawExtension> for Record {
    fn from(raw: RawExtension) -> Self {
        Self {
            key: raw.ext,
            category: raw.category,
            safe: raw.safe,
            note: raw.note,
        }
    }
}

impl From<RawFilename> for Record {
    fn from(raw: RawFilename) -> Self {
        Self {
            key: raw.name,
            category: raw.category,
            safe: raw.safe,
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
            note: raw.note,
        }
    }
}

/// Validates one rule as written (`raw`, the `index`-th of `table` in
/// `file`), prefixing any error with the position and key of the entry so
/// that it can be found.
fn validate_record(
    file: &str,
    table: &str,
    index: usize,
    raw: Record,
    check_key: fn(&str) -> Result<(), String>,
) -> Result<Record, SchemaError> {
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
    check_key(&raw.key).map_err(place)?;
    check_common(&raw.category, raw.safe, raw.note.as_deref()).map_err(place)?;
    Ok(raw)
}

/// Validates every rule of one table, in order.
fn validate_table<T: Into<Record>>(
    file: &str,
    table: &str,
    raws: Vec<T>,
    check_key: fn(&str) -> Result<(), String>,
) -> Result<Vec<Record>, SchemaError> {
    let records = raws
        .into_iter()
        .enumerate()
        .map(|(index, raw)| validate_record(file, table, index, raw.into(), check_key))
        .collect::<Result<Vec<_>, _>>()?;
    check_unique(file, table, &records)?;
    Ok(records)
}

/// Rejects a key that occurs twice in one table.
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

/// Parses and validates the text of `data/extensions.toml`, returning its
/// rules sorted bytewise by extension.
pub(crate) fn parse_extensions(file: &str, text: &str) -> Result<Vec<Record>, SchemaError> {
    let parsed: ExtensionsFile = toml::from_str(text).map_err(|cause| error(file, cause))?;
    check_meta(file, &parsed.meta, "extensions")?;
    let mut records = validate_table(file, "entry", parsed.entry, check_extension)?;
    records.sort_by(|left, right| left.key.as_bytes().cmp(right.key.as_bytes()));
    Ok(records)
}

/// Parses and validates the text of `data/filenames.toml`, returning its
/// exact names (sorted bytewise) and its patterns (in file order).
pub(crate) fn parse_filenames(
    file: &str,
    text: &str,
) -> Result<(Vec<Record>, Vec<Record>), SchemaError> {
    let parsed: FilenamesFile = toml::from_str(text).map_err(|cause| error(file, cause))?;
    check_meta(file, &parsed.meta, "filenames")?;
    let mut names = validate_table(file, "entry", parsed.entry, check_filename)?;
    names.sort_by(|left, right| left.key.as_bytes().cmp(right.key.as_bytes()));
    let patterns = validate_table(file, "pattern", parsed.pattern, check_pattern)?;
    Ok((names, patterns))
}

/// Parses and validates both data files.
pub(crate) fn parse(extensions_text: &str, filenames_text: &str) -> Result<Tables, SchemaError> {
    let extensions = parse_extensions("data/extensions.toml", extensions_text)?;
    let (filenames, patterns) = parse_filenames("data/filenames.toml", filenames_text)?;
    Ok(Tables {
        extensions,
        filenames,
        patterns,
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
        let note = record
            .note
            .as_ref()
            .map_or_else(|| "None".to_owned(), |text| format!("Some({text:?})"));
        let _ = writeln!(
            output,
            "    Rule {{ kind: RuleKind::{kind}, key: {:?}, category: Category::{}, safe: {}, note: {note} }},",
            record.key,
            category_variant(&record.category),
            record.safe,
        );
    }
    let _ = writeln!(output, "];");
    let _ = writeln!(output);
}

/// Renders the validated tables as the Rust source that `src/data.rs`
/// includes. The output depends only on the data, so it is reproducible.
pub(crate) fn render(tables: &Tables) -> String {
    let mut output = String::from(
        "// @generated by build.rs from data/extensions.toml and data/filenames.toml.\n\
         // Do not edit: change the data files instead.\n\n",
    );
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
        "PATTERNS",
        "Pattern",
        "The pattern rules, in the order of the data file.",
        &tables.patterns,
    );
    let longest = tables
        .extensions
        .iter()
        .map(|record| record.key.len())
        .max()
        .unwrap_or(0);
    output.push_str("/// The length in bytes of the longest extension in [`EXTENSIONS`].\n");
    {
        use std::fmt::Write as _;
        // Writing to a String cannot fail.
        let _ = writeln!(
            output,
            "pub(crate) const LONGEST_EXTENSION: usize = {longest};"
        );
    }
    output
}

#[cfg(test)]
mod tests {
    //! Tests of every rule of the schema, and of the generated code.

    use super::*;

    /// A minimal, valid extensions file with the given entries appended.
    fn extensions_file(entries: &str) -> String {
        format!("[meta]\nschema = 1\nkind = \"extensions\"\n{entries}")
    }

    /// A minimal, valid filenames file with the given tables appended.
    fn filenames_file(tables: &str) -> String {
        format!("[meta]\nschema = 1\nkind = \"filenames\"\n{tables}")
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

    /// A valid file parses, and its entries come back sorted bytewise.
    #[test]
    fn valid_extensions_are_sorted() {
        let records = parse_extensions(
            "x.toml",
            &extensions_file(
                "[[entry]]\next = \"tmp\"\ncategory = \"temp\"\nsafe = true\n\
                 [[entry]]\next = \"bak\"\ncategory = \"backup\"\nsafe = false\nnote = \"A backup.\"\n",
            ),
        )
        .expect("valid data");
        let keys: Vec<_> = records.iter().map(|record| record.key.as_str()).collect();
        assert_eq!(keys, ["bak", "tmp"]);
        assert_eq!(records[0].note.as_deref(), Some("A backup."));
        assert!(!records[0].safe);
    }

    /// A file with no entries at all is valid and empty.
    #[test]
    fn empty_tables_are_valid() {
        let extensions = parse_extensions("x.toml", &extensions_file("")).expect("valid");
        assert_eq!(extensions.len(), 0);
        let (names, patterns) = parse_filenames("f.toml", &filenames_file("")).expect("valid");
        assert_eq!((names.len(), patterns.len()), (0, 0));
    }

    /// Text that is not TOML is reported with the file name.
    #[test]
    fn malformed_toml_is_rejected() {
        let message = parse_extensions("x.toml", "this is = = not toml")
            .expect_err("rejected")
            .to_string();
        assert!(message.starts_with("x.toml: "), "{message}");
    }

    /// The schema version and the kind of the file are both enforced.
    #[test]
    fn meta_is_enforced() {
        let wrong_schema =
            parse_extensions("x.toml", "[meta]\nschema = 2\nkind = \"extensions\"\n")
                .expect_err("rejected")
                .to_string();
        assert!(
            wrong_schema.contains("schema = 2 is not supported"),
            "{wrong_schema}"
        );
        let wrong_kind = parse_extensions("x.toml", "[meta]\nschema = 1\nkind = \"filenames\"\n")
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

    /// File names may not hold separators or control characters, and may
    /// not be the directory links "." and "..".
    #[test]
    fn filenames_are_checked() {
        for (name, expected) in [
            ("", "1 to 255 bytes"),
            ("a/b", "path separators"),
            ("a\\b", "path separators"),
            ("a\u{0}b", "control characters"),
            ("a\nb", "control characters"),
            (".", "directory link"),
            ("..", "directory link"),
        ] {
            let message = check_filename(name).expect_err("rejected");
            assert!(message.contains(expected), "{name:?}: {message}");
        }
        assert!(check_filename(&"x".repeat(256)).is_err());
        assert_eq!(check_filename(".DS_Store"), Ok(()));
        assert_eq!(check_filename(&"x".repeat(255)), Ok(()));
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
        for glob in ["~$*", ".#*", "*.swp", ".*.swp", ".~lock.*", ".nfs*"] {
            assert_eq!(check_pattern(glob), Ok(()), "{glob:?}");
        }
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
        let message =
            filenames_error("[[pattern]]\nglob = \"x\"\ncategory = \"lock\"\nsafe = true\n");
        assert!(
            message.starts_with("f.toml: [[pattern]] number 1 (\"x\"): "),
            "{message}"
        );
        let message =
            filenames_error("[[entry]]\nname = \"..\"\ncategory = \"lock\"\nsafe = true\n");
        assert!(message.contains("[[entry]] number 1"), "{message}");
    }

    /// Duplicate keys are rejected in every table.
    #[test]
    fn duplicates_are_rejected() {
        let entry = "[[entry]]\next = \"tmp\"\ncategory = \"temp\"\nsafe = true\n";
        let message = extensions_error(&format!("{entry}{entry}"));
        assert!(message.contains("occurs more than once"), "{message}");
        let entry = "[[entry]]\nname = \"a\"\ncategory = \"temp\"\nsafe = true\n";
        let message = filenames_error(&format!("{entry}{entry}"));
        assert!(
            message.contains("[[entry]] \"a\" occurs more than once"),
            "{message}"
        );
        let pattern = "[[pattern]]\nglob = \"ab*\"\ncategory = \"temp\"\nsafe = true\n";
        let message = filenames_error(&format!("{pattern}{pattern}"));
        assert!(
            message.contains("[[pattern]] \"ab*\" occurs more than once"),
            "{message}"
        );
    }

    /// Names are sorted bytewise and patterns keep their file order.
    #[test]
    fn filenames_parse_in_order() {
        let (names, patterns) = parse_filenames(
            "f.toml",
            &filenames_file(
                "[[entry]]\nname = \"b\"\ncategory = \"cache\"\nsafe = true\n\
                 [[entry]]\nname = \"B\"\ncategory = \"cache\"\nsafe = true\n\
                 [[pattern]]\nglob = \"zz*\"\ncategory = \"lock\"\nsafe = false\nnote = \"Z.\"\n\
                 [[pattern]]\nglob = \"aa*\"\ncategory = \"lock\"\nsafe = true\n",
            ),
        )
        .expect("valid");
        let names: Vec<_> = names.iter().map(|record| record.key.as_str()).collect();
        assert_eq!(names, ["B", "b"]);
        let patterns: Vec<_> = patterns.iter().map(|record| record.key.as_str()).collect();
        assert_eq!(patterns, ["zz*", "aa*"]);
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
            patterns: Vec::new(),
        });
        assert!(output.contains("pub(crate) static EXTENSIONS: [Rule; 0] = [\n];"));
        assert!(output.contains("LONGEST_EXTENSION: usize = 0;"));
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
