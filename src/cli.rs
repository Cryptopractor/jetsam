/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * Support shared by the command-line programs: version and licence text,
 * exit statuses, locale-aware number formatting with correct plurals, and
 * the rendering of verdicts and errors.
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

//! Support shared by the command-line programs `is-junk-file` and
//! `remove-empty-dir`.
//!
//! This module exists for the two programs of this crate and is **not part
//! of the public interface**: it may change in any release.

use std::error::Error as _;

use crate::{JetsamError, NameVerdict, RemoveOutcome};

/// The version line and licence, as `-v` and `--version` print them after
/// the name of the program.
pub const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (jetsam)\n",
    "Copyright (C) 2026 Xanagobe Development Operations\n",
    "Licence GPLv3+: GNU GPL version 3 or later <https://www.gnu.org/licenses/gpl.html>.\n",
    "This is free software: you are free to change and redistribute it.\n",
    "There is NO WARRANTY, to the extent permitted by law."
);

/// The text that `-h` and `--help` print after the options.
pub const AFTER_HELP: &str = concat!(
    "jetsam ",
    env!("CARGO_PKG_VERSION"),
    "\n",
    "Copyright (C) 2026 Xanagobe Development Operations\n",
    "Licence GPLv3+: GNU GPL version 3 or later <https://www.gnu.org/licenses/gpl.html>.\n",
    "This is free software: you are free to change and redistribute it.\n",
    "There is NO WARRANTY, to the extent permitted by law."
);

/// The exit statuses of the programs.
pub mod exit {
    /// The file is junk; the directory was (or, in a dry run, would be)
    /// removed.
    pub const POSITIVE: u8 = 0;
    /// The file is not junk; the directory holds something that is not
    /// junk and nothing was removed.
    pub const NEGATIVE: u8 = 1;
    /// The question could not be answered or the removal not attempted: a
    /// path that does not exist or is of the wrong kind, an I/O error, or
    /// a usage error.
    pub const ERROR: u8 = 2;
    /// A removal began and stopped part-way; only junk was removed.
    pub const INCOMPLETE: u8 = 3;
}

/// The exit status for an error of `remove-empty-dir`.
#[must_use]
pub fn exit_code(error: &JetsamError) -> u8 {
    match error {
        // A refusal is a definite "no": the tree holds something that is not
        // junk, and nothing was removed, so it mirrors is-junk-file's 1.
        JetsamError::ContainsNonJunk { .. } => exit::NEGATIVE,
        // Something was removed before the removal stopped: a caller must be
        // able to tell this apart from both success and refusal.
        JetsamError::Incomplete { .. } => exit::INCOMPLETE,
        // Everything else (not found, not a directory, I/O and permission
        // errors) means the question could not be answered; nothing was
        // removed. JetsamError is non-exhaustive, so a future variant falls
        // here too, the conservative status.
        _ => exit::ERROR,
    }
}

/// How a locale groups the digits of a whole number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grouping {
    /// The separator between groups.
    pub separator: &'static str,
    /// Whether the Indian system is used: the last three digits, then
    /// groups of two (1,23,45,678).
    pub indian: bool,
    /// The fewest digits that may stand before the first separator; with
    /// 2, a four-digit number is not grouped (Spanish, Polish).
    pub minimum_leading: usize,
}

/// The narrow no-break space that French puts between groups.
const NARROW_NO_BREAK_SPACE: &str = "\u{202F}";
/// The no-break space that many European languages put between groups.
const NO_BREAK_SPACE: &str = "\u{A0}";
/// The right single quotation mark that Swiss German and Italian use.
const SWISS_APOSTROPHE: &str = "\u{2019}";

impl Grouping {
    /// Grouping with commas every three digits, as in English.
    pub const COMMA: Self = Self {
        separator: ",",
        indian: false,
        minimum_leading: 1,
    };

    /// The grouping of the locale in the environment: the first of
    /// `LC_ALL`, `LC_NUMERIC` and `LANG` that is set and not empty.
    #[must_use]
    pub fn from_environment() -> Self {
        // POSIX precedence: LC_ALL overrides every category, LC_NUMERIC is
        // the category that governs digit grouping, and LANG is the default.
        // An empty variable counts as unset, as POSIX says.
        let locale = ["LC_ALL", "LC_NUMERIC", "LANG"]
            .iter()
            .filter_map(|name| std::env::var(name).ok())
            .find(|value| !value.is_empty())
            .unwrap_or_default();
        Self::for_locale(&locale)
    }

    /// The grouping of a POSIX locale name such as `en_GB.UTF-8` or
    /// `de_CH@euro`, after the conventions of the Unicode CLDR. An unknown
    /// language, `C` and `POSIX` group with commas.
    #[must_use]
    pub fn for_locale(locale: &str) -> Self {
        // A POSIX locale name is language[_territory][.codeset][@modifier]:
        // the codeset and the modifier say nothing about digit grouping, so
        // they are cut off first.
        let name = locale.split(['.', '@']).next().unwrap_or_default();
        let (language, territory) = name.split_once('_').unwrap_or((name, ""));
        // Most locales differ from English only in the separator.
        let plain = |separator| Self {
            separator,
            ..Self::COMMA
        };
        // The arms run from the most specific (a language in one territory)
        // to the least (a language anywhere); the first match wins, so the
        // territory exceptions must stay above their language's general arm.
        match (language, territory) {
            ("de" | "it" | "rm", "CH" | "LI") => plain(SWISS_APOSTROPHE),
            ("es", "MX" | "US" | "419") => Self::COMMA,
            ("es", _) => Self {
                separator: ".",
                indian: false,
                minimum_leading: 2,
            },
            ("pt", "PT") | ("pl", _) => Self {
                separator: NO_BREAK_SPACE,
                indian: false,
                minimum_leading: 2,
            },
            ("en", "IN") | ("hi" | "bn" | "ta" | "te" | "mr" | "gu" | "kn" | "ml" | "pa", _) => {
                Self {
                    indian: true,
                    ..Self::COMMA
                }
            }
            ("fr", _) => plain(NARROW_NO_BREAK_SPACE),
            (
                "de" | "nl" | "it" | "da" | "id" | "tr" | "el" | "ro" | "sl" | "hr" | "sr" | "bs"
                | "vi" | "is" | "ca" | "eu" | "gl" | "pt",
                _,
            ) => plain("."),
            ("en", "ZA")
            | (
                "ru" | "uk" | "be" | "cs" | "sk" | "fi" | "sv" | "nb" | "nn" | "no" | "hu" | "bg"
                | "lt" | "lv" | "et" | "kk" | "af" | "sq",
                _,
            ) => plain(NO_BREAK_SPACE),
            _ => Self::COMMA,
        }
    }

    /// Formats a whole number with this grouping.
    #[must_use]
    pub fn format(self, number: usize) -> String {
        let digits = number.to_string();
        // A number short enough to stand alone is not grouped: below 1,000
        // everywhere, and below 10,000 where the first group must hold at
        // least two digits (minimum_leading = 2).
        if digits.len() < 3 + self.minimum_leading {
            return digits;
        }
        // Split off the last three digits, then take groups of three (or,
        // in the Indian system, two) from the right.
        let (head, last) = digits.split_at(digits.len() - 3);
        let width = if self.indian { 2 } else { 3 };
        let mut groups = vec![last];
        let mut rest = head;
        while !rest.is_empty() {
            let cut = rest.len().saturating_sub(width);
            groups.push(&rest[cut..]);
            rest = &rest[..cut];
        }
        groups.reverse();
        groups.join(self.separator)
    }
}

/// A count with its unit in the correct number, such as `1 directory` or
/// `1,234 files`.
#[must_use]
pub fn count(number: usize, singular: &str, plural: &str, grouping: Grouping) -> String {
    // English: one is singular; zero and everything else are plural.
    let unit = if number == 1 { singular } else { plural };
    format!("{} {unit}", grouping.format(number))
}

/// The counts of an outcome in words, such as `3 directories, 7 files`.
#[must_use]
pub fn outcome(removed: RemoveOutcome, grouping: Grouping) -> String {
    format!(
        "{}, {}",
        count(
            removed.directories_removed,
            "directory",
            "directories",
            grouping
        ),
        count(removed.files_removed, "file", "files", grouping)
    )
}

/// An error with the whole chain of its causes, the counts of an
/// incomplete removal formatted with `grouping`.
#[must_use]
pub fn render_error(error: &JetsamError, grouping: Grouping) -> String {
    // An incomplete removal is rendered here rather than through Display,
    // so that its counts get the locale's grouping, which the library's
    // locale-independent Display deliberately does not apply.
    if let JetsamError::Incomplete { removed, source } = error {
        return format!(
            "removal stopped after removing {}: {}",
            outcome(*removed, grouping),
            render_error(source, grouping)
        );
    }
    // The library's messages do not repeat their causes (the Rust API
    // guidelines), so a person-facing message walks the chain itself:
    // "I/O error on 'x': Permission denied (os error 13)".
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(inner) = cause {
        text.push_str(": ");
        text.push_str(&inner.to_string());
        cause = inner.source();
    }
    text
}

/// Explains a verdict in one line: the rule that decided it, its category,
/// whether it is safe, and its note.
#[must_use]
pub fn explain(verdict: NameVerdict) -> String {
    // The verdict, not the rule alone, decides the wording: a companion's
    // rule is safe, yet a companion whose file is still there is kept.
    let (rule, safety) = match verdict {
        NameVerdict::Unlisted => return "no rule matches this name".to_owned(),
        NameVerdict::Junk(rule) => (rule, "safe to delete"),
        NameVerdict::Unsafe(rule) => (rule, "not safe to delete"),
        NameVerdict::Companion(rule) => (
            rule,
            "kept while the file it accompanies is there and is not junk",
        ),
        NameVerdict::Describer(rule) => (
            rule,
            "kept while its folder holds something it describes that is not junk",
        ),
    };
    match rule.note {
        Some(note) => format!("{rule}, {}, {safety}: {note}", rule.category),
        None => format!("{rule}, {}, {safety}", rule.category),
    }
}

#[cfg(test)]
mod tests {
    //! Tests of the formatting and mapping helpers.

    use std::io;
    use std::path::PathBuf;

    use super::*;
    use crate::{NonJunkReason, classify_name};

    /// Separators and grouping systems follow the locale.
    #[test]
    fn locales_choose_their_grouping() {
        let cases = [
            ("en_GB.UTF-8", 1_234_567, "1,234,567"),
            ("C", 1_234_567, "1,234,567"),
            ("", 1_234, "1,234"),
            ("de_DE.UTF-8", 1_234_567, "1.234.567"),
            ("de_CH.UTF-8", 1_234_567, "1\u{2019}234\u{2019}567"),
            ("fr_FR.UTF-8", 1_234, "1\u{202F}234"),
            ("ru_RU", 1_234, "1\u{A0}234"),
            ("pt_BR", 1_234, "1.234"),
            ("pt_PT", 1_234, "1234"),
            ("pt_PT", 12_345, "12\u{A0}345"),
            ("es_ES", 1_234, "1234"),
            ("es_ES@euro", 12_345, "12.345"),
            ("es_MX", 1_234, "1,234"),
            ("pl_PL", 1_234, "1234"),
            ("pl_PL", 12_345, "12\u{A0}345"),
            ("en_ZA", 1_234, "1\u{A0}234"),
            ("en_IN", 12_345_678, "1,23,45,678"),
            ("hi_IN", 123_456, "1,23,456"),
            ("xx_YY", 1_234, "1,234"),
        ];
        for (locale, number, expected) in cases {
            assert_eq!(
                Grouping::for_locale(locale).format(number),
                expected,
                "{locale}"
            );
        }
    }

    /// Small numbers are never grouped; boundaries are exact.
    #[test]
    fn grouping_boundaries() {
        let comma = Grouping::COMMA;
        for (number, expected) in [
            (0, "0"),
            (999, "999"),
            (1_000, "1,000"),
            (999_999, "999,999"),
            (1_000_000, "1,000,000"),
        ] {
            assert_eq!(comma.format(number), expected);
        }
        let indian = Grouping::for_locale("en_IN");
        for (number, expected) in [
            (999, "999"),
            (1_000, "1,000"),
            (100_000, "1,00,000"),
            (1_000_000_000, "1,00,00,00,000"),
        ] {
            assert_eq!(indian.format(number), expected);
        }
    }

    /// The environment is read in the POSIX order of precedence. The
    /// variables of the test process are not ours to change (and changing
    /// them needs unsafe code), so the expectation is computed from them
    /// independently; the command-line tests set them explicitly.
    #[test]
    fn environment_is_read() {
        let value = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
        let locale = value("LC_ALL")
            .or_else(|| value("LC_NUMERIC"))
            .or_else(|| value("LANG"))
            .unwrap_or_default();
        assert_eq!(Grouping::from_environment(), Grouping::for_locale(&locale));
    }

    /// Units take the singular for one and the plural otherwise.
    #[test]
    fn counts_use_correct_plurals() {
        let comma = Grouping::COMMA;
        assert_eq!(count(1, "file", "files", comma), "1 file");
        assert_eq!(count(0, "file", "files", comma), "0 files");
        assert_eq!(count(1_234, "file", "files", comma), "1,234 files");
        let removed = RemoveOutcome {
            directories_removed: 1,
            files_removed: 1_234,
        };
        assert_eq!(outcome(removed, comma), "1 directory, 1,234 files");
    }

    /// Errors render with their causes and map to their exit statuses.
    #[test]
    fn errors_render_and_map() {
        let comma = Grouping::COMMA;
        let io_error = JetsamError::Io {
            path: PathBuf::from("x"),
            source: io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
        };
        assert_eq!(render_error(&io_error, comma), "I/O error on 'x': denied");
        assert_eq!(exit_code(&io_error), exit::ERROR);
        let refusal = JetsamError::ContainsNonJunk {
            path: PathBuf::from("t/a.py"),
            reason: NonJunkReason::Unlisted,
        };
        assert_eq!(exit_code(&refusal), exit::NEGATIVE);
        let stopped = JetsamError::Incomplete {
            removed: RemoveOutcome {
                directories_removed: 0,
                files_removed: 1_500,
            },
            source: Box::new(refusal),
        };
        assert_eq!(
            render_error(&stopped, comma),
            "removal stopped after removing 0 directories, 1,500 files: found non-junk entry 't/a.py': its name matches no junk rule"
        );
        assert_eq!(exit_code(&stopped), exit::INCOMPLETE);
        assert_eq!(
            exit_code(&JetsamError::NotFound(PathBuf::from("y"))),
            exit::ERROR
        );
    }

    /// Verdicts explain themselves, with and without notes.
    #[test]
    fn verdicts_are_explained() {
        assert_eq!(explain(NameVerdict::Unlisted), "no rule matches this name");
        let junk = explain(classify_name("a.temp"));
        assert!(
            junk.starts_with("extension \"temp\", temp, safe to delete: "),
            "{junk}"
        );
        let unsafe_rule = explain(classify_name("Cargo.lock"));
        assert!(
            unsafe_rule.starts_with("extension \"lock\", lock, not safe to delete: "),
            "{unsafe_rule}"
        );
        let mut rule = *classify_name("a.temp").rule().expect("a rule");
        rule.note = None;
        let leaked: &'static crate::data::Rule = Box::leak(Box::new(rule));
        assert_eq!(
            explain(NameVerdict::Junk(leaked)),
            "extension \"temp\", temp, safe to delete"
        );
        let describer = explain(classify_name(".DS_Store"));
        assert!(
            describer.starts_with(
                "file name \".DS_Store\", os-metadata, kept while its folder holds something it describes that is not junk: "
            ),
            "{describer}"
        );
    }

    /// The version text carries the licence and the disclaimer.
    #[test]
    fn version_text_carries_the_licence() {
        assert!(VERSION.starts_with(env!("CARGO_PKG_VERSION")));
        for text in [VERSION, AFTER_HELP] {
            assert!(text.contains("GNU GPL version 3 or later"));
            assert!(text.contains("There is NO WARRANTY"));
        }
    }
}
