/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * Support shared by the command-line programs: version and licence text,
 * exit statuses, output that never panics, the grouping of digits after
 * the Unicode CLDR in the codeset of the locale, correct plurals, the
 * escaping of the paths they print, and the rendering of verdicts and
 * errors.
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

//! Support shared by the command-line programs `is-junk-file`,
//! `remove-empty-dir` and `clean-dir`.
//!
//! This module exists for the programs of this crate and is **not part
//! of the public interface**: it may change in any release.
//!
//! # Output that never panics
//!
//! The programs write their answer with [`print_answer`] and their messages
//! with [`print_message`], never with `println!` or `eprintln!`. Those
//! macros panic when a stream cannot be written, a pipe whose reader has
//! gone (`EPIPE`, which the Rust runtime turns from a signal into an error)
//! or a full disk (`ENOSPC`), and the panic would replace the exit status
//! that the program earned, after an irreversible removal perhaps, by the
//! undocumented status 101. A failure to write the answer is reported on
//! standard error instead, with the answer itself so that it is not lost,
//! and the exit status stands.
//!
//! # Paths
//!
//! Every path that the programs print, on either stream (a file in the
//! report of a cleaning, the path named by an error or a refusal), is
//! written by [`escape_path`], never by `Path::display`. A name may hold a
//! line feed, a carriage return or an escape sequence: printed as it is,
//! it would forge lines of output, which a script reads line by line, or
//! drive the terminal. A name that is not valid text would be shown with
//! U+FFFD in place of what it holds, which cannot be told from a real
//! U+FFFD. The escaping is reversible, and leaves an ordinary name as it
//! is, a Windows path too unless one of its backslashes stands where an
//! escape could begin; [`escape_os_str`] documents it exactly.
//!
//! # Numbers
//!
//! Counts are grouped as the Unicode CLDR says for the locale of the
//! environment ([`Grouping`]): the separator, the sizes of the groups and
//! the minimum grouping digits, from a table derived from CLDR 48. The
//! separator is written as it is only where the character-type locale says
//! that the output is UTF-8; elsewhere an ASCII character stands in for it
//! ([`Separator::ascii`]), so that a terminal in another codeset shows no
//! mojibake.

use std::error::Error as _;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;

use crate::data::Platform;
use crate::{CleanOutcome, JetsamError, NameVerdict, Options, RemoveOutcome};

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

/// The text that `--help` prints after the options: `text` (such as the
/// table of exit statuses), then the version and licence of
/// [`AFTER_HELP`], so that the long help ends as the short one does.
#[must_use]
pub fn with_licence(text: &str) -> String {
    format!("{text}\n\n{AFTER_HELP}")
}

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
    /// A removal began and stopped part-way, or a cleaning met failures
    /// and carried on; only junk was removed.
    pub const INCOMPLETE: u8 = 3;

    /// The status of a program stopped by the signal `signal`, as shells
    /// give it: 128 and the number of the signal (130 for `SIGINT`, also
    /// Ctrl+C on Windows; 143 for `SIGTERM`; 129 for `SIGHUP`), at most 255.
    #[must_use]
    pub fn interrupted(signal: i32) -> u8 {
        u8::try_from(signal.clamp(0, 127) + 128).unwrap_or(u8::MAX)
    }
}

// ---------------------------------------------------------------------------
// Interruption
// ---------------------------------------------------------------------------

/// The signals that interrupt `remove-empty-dir` and `clean-dir`: `SIGINT`
/// (Ctrl+C), `SIGTERM` and `SIGHUP` (a closed terminal).
#[cfg(unix)]
const WATCHED: [std::ffi::c_int; 3] = [
    signal_hook::consts::SIGINT,
    signal_hook::consts::SIGTERM,
    signal_hook::consts::SIGHUP,
];

/// The signals that interrupt `remove-empty-dir` and `clean-dir` on
/// Windows: `SIGINT`, which the C runtime raises for Ctrl+C, and `SIGTERM`.
#[cfg(windows)]
const WATCHED: [std::ffi::c_int; 2] = [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM];

/// The signals that interrupt the programs elsewhere: none is watched.
#[cfg(not(any(unix, windows)))]
const WATCHED: [std::ffi::c_int; 0] = [];

/// An interruption of a program by a signal: the flag that the handlers of
/// [`Interruption::watch`] set, which the walk asks between two removals
/// ([`Interruption::stop`]). So that a program stopped by Ctrl+C, `SIGTERM`
/// or `SIGHUP` has printed every file that it removed and their count, and
/// exits with the status of the signal ([`exit::interrupted`]): killed by
/// the signal itself, `clean-dir` lost its last line about half the time
/// (the second review of 0.4.0).
#[derive(Debug, Clone, Default)]
pub struct Interruption {
    /// The number of the last signal received, 0 before any.
    received: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Interruption {
    /// Watches the signals that interrupt the programs: from now on, each
    /// sets the flag rather than ending the process. A signal that cannot
    /// be watched keeps its own action.
    #[must_use]
    pub fn watch() -> Self {
        let interruption = Self::default();
        for signal in WATCHED {
            let number = usize::try_from(signal).unwrap_or(usize::MAX);
            let _ = signal_hook::flag::register_usize(
                signal,
                std::sync::Arc::clone(&interruption.received),
                number,
            );
        }
        interruption
    }

    /// The signal received, if any.
    #[must_use]
    pub fn signal(&self) -> Option<i32> {
        match self.received.load(std::sync::atomic::Ordering::SeqCst) {
            0 => None,
            number => Some(i32::try_from(number).unwrap_or(i32::MAX)),
        }
    }

    /// Whether a signal has been received: what the walk asks between two
    /// removals.
    #[must_use]
    pub fn stop(&self) -> bool {
        self.signal().is_some()
    }
}

/// The line that a program prints on standard error when a signal has
/// stopped it (`interrupted by signal 2: stopped part-way`).
#[must_use]
pub fn interrupted_message(signal: i32) -> String {
    format!("interrupted by signal {signal}: stopped part-way; only junk was removed")
}

/// The exit status of `program`, which ended with `status`, unless a signal
/// of `interruption` stopped it: then, after a line on standard error that
/// says so ([`interrupted_message`]), the signal's ([`exit::interrupted`]).
#[must_use]
pub fn finish(program: &str, status: u8, interruption: &Interruption) -> u8 {
    match interruption.signal() {
        Some(signal) => {
            print_message(program, &interrupted_message(signal));
            exit::interrupted(signal)
        }
        None => status,
    }
}

/// The exit status for an error of `remove-empty-dir` or `clean-dir`.
#[must_use]
pub fn exit_code(error: &JetsamError) -> u8 {
    match error {
        // A refusal is a definite "no": the tree holds something that is not
        // junk, and nothing was removed, so it mirrors is-junk-file's 1.
        JetsamError::ContainsNonJunk { .. } => exit::NEGATIVE,
        // Something was removed before the removal stopped, or a cleaning
        // went on past failures: a caller must be able to tell this apart
        // from both success and refusal.
        JetsamError::Incomplete { .. } | JetsamError::IncompleteClean { .. } => exit::INCOMPLETE,
        // Everything else (not found, not a directory, I/O and permission
        // errors, refusals the check predicted) means the question could not
        // be answered; nothing was removed. JetsamError is non-exhaustive, so
        // a future variant falls here too, the conservative status.
        _ => exit::ERROR,
    }
}

// ---------------------------------------------------------------------------
// Output that never panics
// ---------------------------------------------------------------------------

/// Writes the answer of `program` (`text`, one or more lines without the
/// final line break) to `out`, and flushes it.
///
/// If the answer cannot be written, the failure is reported on `err`,
/// followed by the answer itself, line by line, so that the outcome of
/// something that has already happened (a removal) is not lost:
///
/// ```text
/// remove-empty-dir: cannot write to standard output: Broken pipe (os error 32)
/// remove-empty-dir: it would have printed: removed 1 directory, 3 files
/// ```
///
/// A failure to write to `err` as well is ignored: there is nowhere left to
/// report it, and the exit status, which the caller sets whatever happens
/// here, still says what the program did. Nothing here panics.
///
/// Returns whether the answer was written.
pub fn deliver(program: &str, text: &str, out: &mut impl Write, err: &mut impl Write) -> bool {
    // writeln! returns the error that println! would have panicked on; the
    // flush makes sure that nothing is left in a buffer to fail later,
    // unseen, when the runtime flushes standard output at exit.
    let written = writeln!(out, "{text}").and_then(|()| out.flush());
    let Err(error) = written else {
        return true;
    };
    // The report goes to the stream that is still there. Each line carries
    // the name of the program, as every message of these programs does, so
    // that a log of standard error says who wrote it.
    let _ = writeln!(err, "{program}: cannot write to standard output: {error}");
    for line in text.lines() {
        let _ = writeln!(err, "{program}: it would have printed: {line}");
    }
    let _ = err.flush();
    false
}

/// Prints the answer of `program` on standard output: [`deliver`] with the
/// standard streams of the process.
pub fn print_answer(program: &str, text: &str) {
    // The two locks are distinct, so holding both cannot deadlock; holding
    // them keeps the lines of the answer, or of its report, together.
    deliver(
        program,
        text,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    );
}

/// Prints `message` on standard error, after the name of `program`
/// (`remove-empty-dir: not removed: ...`).
///
/// A failure to write it is ignored rather than allowed to panic: there is
/// nowhere left to report it, and the exit status still says what
/// happened.
pub fn print_message(program: &str, message: &str) {
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "{program}: {message}");
    let _ = err.flush();
}

// ---------------------------------------------------------------------------
// Paths, escaped
// ---------------------------------------------------------------------------

// The escaping lives in the library, which names paths in the words of some
// refusals too (the folders of the system: see remove_empty::system_folders);
// the programs print every path through it.
pub use crate::escape::{escape_os_str, escape_path};

// ---------------------------------------------------------------------------
// The grouping of digits
// ---------------------------------------------------------------------------

/// A character that separates the groups of digits of a number, as the
/// Unicode CLDR gives it for Latin digits, which are the digits these
/// programs print.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Separator {
    /// U+002C COMMA: English, Chinese, Japanese, Hindi, Arabic (with Latin
    /// digits) and most of the world.
    Comma,
    /// U+002E FULL STOP: German, the Spanish of Spain, Italian, Dutch,
    /// Portuguese of Brazil, Turkish and many more.
    FullStop,
    /// U+0027 APOSTROPHE: the German, Italian and English of Switzerland,
    /// the German of Liechtenstein, Swiss German, Setswana.
    Apostrophe,
    /// U+00A0 NO-BREAK SPACE: Russian, Polish, Czech, Swedish, Norwegian,
    /// Finnish, the French of Canada, the German of Austria.
    NoBreakSpace,
    /// U+202F NARROW NO-BREAK SPACE: French (outside Canada, Luxembourg and
    /// Morocco), Romansh, Venetian, Esperanto.
    NarrowNoBreakSpace,
    /// U+060C ARABIC COMMA: Kashmiri (in its Arabic script) and N'Ko.
    ArabicComma,
}

impl Separator {
    /// The separator itself, for output that is UTF-8.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Comma => ",",
            Self::FullStop => ".",
            Self::Apostrophe => "'",
            Self::NoBreakSpace => "\u{A0}",
            Self::NarrowNoBreakSpace => "\u{202F}",
            Self::ArabicComma => "\u{60C}",
        }
    }

    /// The ASCII character that stands in for the separator where the
    /// output is not UTF-8: a plain space for the no-break spaces (the
    /// space of ISO 31-0 between groups), a comma for the Arabic comma, and
    /// the separator itself where it is ASCII already. ASCII is the one
    /// repertoire that every codeset a terminal may use has in common.
    #[must_use]
    pub const fn ascii(self) -> &'static str {
        match self {
            Self::NoBreakSpace | Self::NarrowNoBreakSpace => " ",
            Self::Comma | Self::ArabicComma => ",",
            Self::FullStop => ".",
            Self::Apostrophe => "'",
        }
    }
}

/// How a locale groups the digits of a whole number, after the Unicode
/// CLDR, and whether its separator may be written as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grouping {
    /// The separator between groups.
    pub separator: Separator,
    /// The size of the last group, the one nearest the end of the number:
    /// three everywhere except in Toki Pona (two). Zero means that digits
    /// are not grouped at all.
    pub primary: u8,
    /// The size of every group in front of the last: three in most locales,
    /// two in the Indian system (`1,23,45,678`). Zero means the primary
    /// size.
    pub secondary: u8,
    /// CLDR's minimum grouping digits: a number is grouped only if at least
    /// this many digits stand in front of its last group. With 2, a
    /// four-digit number stands alone (Spanish `1234`, but `12.345` and
    /// `1.234.567`); with 3 (Ewe), a five-digit one too.
    pub minimum_grouping_digits: u8,
    /// Whether the separator is written as its ASCII stand-in, because the
    /// output is not UTF-8 (see [`Grouping::from_variables`]).
    pub ascii: bool,
}

/// Whether the C library of this platform takes a locale name without a
/// codeset (`fr_FR`) to mean UTF-8.
///
/// macOS links the character type of every such locale to `C.UTF-8` (as
/// `/usr/share/locale/fr_FR/LC_CTYPE` shows), and the C libraries of
/// Android (bionic) and of musl know no other codeset than UTF-8. glibc, by
/// contrast, gives such a name the traditional codeset of its locale
/// (ISO 8859-1 for `fr_FR`), or falls back to the C locale, which is ASCII,
/// if that locale was not generated. The BSDs install their locales under
/// names with a codeset only, and the C library of Windows does not read
/// these variables at all (neither has been tried here). Where the platform
/// is not known to say UTF-8, the safe assumption is that the output is
/// not UTF-8: ASCII is right in every codeset.
const BARE_NAME_IS_UTF8: bool = cfg!(any(
    target_vendor = "apple",
    target_os = "android",
    target_env = "musl"
));

impl Grouping {
    /// Commas between groups of three, as in English: the grouping of the C
    /// locale, of the root locale of CLDR, and of any language the table
    /// does not list.
    pub const COMMA: Self = Self::shape(Separator::Comma, 3, 3, 1);

    /// A grouping with the separator written as it is.
    #[must_use]
    pub const fn shape(
        separator: Separator,
        primary: u8,
        secondary: u8,
        minimum_grouping_digits: u8,
    ) -> Self {
        Self {
            separator,
            primary,
            secondary,
            minimum_grouping_digits,
            ascii: false,
        }
    }

    /// The grouping of the locale in the environment of the process (see
    /// [`Grouping::from_variables`]).
    #[must_use]
    pub fn from_environment() -> Self {
        // A closure rather than the function itself: var_os is generic over
        // its argument, and only a closure accepts a name of any lifetime.
        Self::from_variables(|name| std::env::var_os(name))
    }

    /// The grouping that the locale variables give, read through
    /// `variable`, which is given the name of a variable and returns its
    /// value if it is set.
    ///
    /// Two locale categories are involved, each decided as POSIX says, by
    /// the first of `LC_ALL`, the category's own variable and `LANG` that is
    /// set and not empty, even if its value names no locale that exists:
    ///
    /// - the numeric category (`LC_NUMERIC`) chooses the grouping, through
    ///   [`Grouping::for_locale`]; a value that is not valid UTF-8 names no
    ///   locale that this program knows, and gets the grouping of an unknown
    ///   locale, [`Grouping::COMMA`];
    /// - the character-type category (`LC_CTYPE`) says how text is encoded,
    ///   which is what the terminal shows: unless it is UTF-8
    ///   ([`is_utf8_locale`]), the separator is written as its ASCII
    ///   stand-in. With no variable set at all, the locale is C, and ASCII.
    #[must_use]
    pub fn from_variables(variable: impl Fn(&str) -> Option<OsString>) -> Self {
        // The value that decides a category, if any variable is set.
        let decisive = |category: &str| {
            ["LC_ALL", category, "LANG"]
                .into_iter()
                .filter_map(&variable)
                .find(|value| !value.is_empty())
        };
        let grouping = decisive("LC_NUMERIC").map_or(Self::COMMA, |value| {
            value.to_str().map_or(Self::COMMA, Self::for_locale)
        });
        let utf8 =
            decisive("LC_CTYPE").is_some_and(|value| value.to_str().is_some_and(is_utf8_locale));
        if utf8 { grouping } else { grouping.in_ascii() }
    }

    /// The grouping of a POSIX locale name such as `en_GB.UTF-8`,
    /// `sr_RS@latin` or `de_CH`, after the Unicode CLDR, with the separator
    /// written as it is. An unknown language, `C` and `POSIX` group with
    /// commas.
    ///
    /// The name is taken apart by [`LocaleName::parse`], and its language,
    /// script and territory are looked up in a table derived from CLDR 48
    /// (see the private module `cldr`), falling back as ICU does: from the
    /// language with its script and territory to the language with its
    /// script, or from the language in its territory, to the language alone,
    /// and from there to [`Grouping::COMMA`]. The codeset plays no part
    /// here; [`Grouping::from_variables`] applies it.
    #[must_use]
    pub fn for_locale(locale: &str) -> Self {
        let name = LocaleName::parse(locale);
        cldr::lookup(&name.language, &name.script, &name.territory)
    }

    /// The same grouping, with the separator written as its ASCII stand-in.
    #[must_use]
    pub const fn in_ascii(self) -> Self {
        Self {
            ascii: true,
            ..self
        }
    }

    /// The separator as it is written: itself, or its ASCII stand-in.
    #[must_use]
    pub const fn separator_text(self) -> &'static str {
        if self.ascii {
            self.separator.ascii()
        } else {
            self.separator.text()
        }
    }

    /// Formats a whole number with this grouping, in Latin digits.
    #[must_use]
    pub fn format(self, number: usize) -> String {
        let digits = number.to_string();
        let primary = usize::from(self.primary);
        // ICU's rule (Grouper::groupAtPosition): the number is grouped only
        // if at least the minimum grouping digits stand in front of its last
        // group, so below 1,000 nowhere, and below 10,000 where the minimum
        // is 2. A minimum of 0 counts as 1, as in ICU, which also keeps the
        // split below in bounds.
        let minimum = usize::from(self.minimum_grouping_digits.max(1));
        if primary == 0 || digits.len() < primary + minimum {
            return digits;
        }
        // Split off the last group, then take groups of the secondary size
        // from the right. A secondary size of 0 would never shorten the rest,
        // so it means the primary size.
        let secondary = match self.secondary {
            0 => primary,
            size => usize::from(size),
        };
        let (head, last) = digits.split_at(digits.len() - primary);
        let mut groups = vec![last];
        let mut rest = head;
        while !rest.is_empty() {
            let cut = rest.len().saturating_sub(secondary);
            groups.push(&rest[cut..]);
            rest = &rest[..cut];
        }
        groups.reverse();
        groups.join(self.separator_text())
    }
}

/// A POSIX locale name taken apart: `language[_territory][.codeset][@modifier]`,
/// as in `sr_RS.UTF-8@latin`, with the script that CLDR names (`Latn`) in
/// place of the modifier that chose it.
///
/// Parsing is lenient where leniency cannot mislead: case is normalised, a
/// hyphen separates the parts as well as an underscore (`en-GB`), a script
/// may be written in the name itself (`zh_Hant_TW`), and parts that say
/// nothing about the grouping of digits (a variant such as `valencia`, the
/// modifier `euro`) are ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocaleName {
    /// The language, in lower case (`sr`; `c` for the C locale); empty if
    /// the name is empty.
    pub language: String,
    /// The script in the title case of ISO 15924 (`Latn`), from the name
    /// itself or from its modifier (`@latin`); empty if neither gives one.
    pub script: String,
    /// The territory, in upper case (`RS`), or a UN M.49 area (`419`);
    /// empty if the name has none.
    pub territory: String,
    /// The codeset, as written (`UTF-8`); `None` if the name has none.
    pub codeset: Option<String>,
}

impl LocaleName {
    /// Takes a locale name apart (see [`LocaleName`]).
    #[must_use]
    pub fn parse(name: &str) -> Self {
        // The modifier comes last, after the codeset, so it is cut off
        // first: sr_RS.UTF-8@latin.
        let (rest, modifier) = name
            .split_once('@')
            .map_or((name, None), |(rest, modifier)| (rest, Some(modifier)));
        let (rest, codeset) = rest
            .split_once('.')
            .map_or((rest, None), |(rest, codeset)| (rest, Some(codeset)));
        let mut parts = rest.split(['_', '-']);
        let mut parsed = Self {
            language: parts.next().unwrap_or_default().to_ascii_lowercase(),
            codeset: codeset.map(str::to_owned),
            ..Self::default()
        };
        for part in parts {
            let letters = part.bytes().all(|byte| byte.is_ascii_alphabetic());
            let digits = part.bytes().all(|byte| byte.is_ascii_digit());
            if part.len() == 4 && letters && parsed.script.is_empty() && parsed.territory.is_empty()
            {
                // A script comes before the territory: four letters (Latn).
                let lower = part.to_ascii_lowercase();
                parsed.script = lower[..1].to_ascii_uppercase() + &lower[1..];
            } else if parsed.territory.is_empty()
                && ((part.len() == 2 && letters) || (part.len() == 3 && digits))
            {
                // A territory: two letters (GB), or three digits (419).
                parsed.territory = part.to_ascii_uppercase();
            }
            // Anything else, such as a variant, says nothing about grouping.
        }
        // A script in the name itself wins over one chosen by the modifier.
        if parsed.script.is_empty() {
            parsed
                .script
                .push_str(modifier.map_or("", script_of_modifier));
        }
        parsed
    }
}

/// The ISO 15924 script that a modifier of a glibc locale name chooses
/// (`sr_RS@latin`, `uz_UZ@cyrillic`, `ks_IN@devanagari`, and Tatar's
/// `tt_RU@iqtelif`, its Latin alphabet), or the empty string for a modifier
/// that chooses none (`@euro`, `@valencia`).
fn script_of_modifier(modifier: &str) -> &'static str {
    match modifier.to_ascii_lowercase().as_str() {
        "latin" | "iqtelif" => "Latn",
        "cyrillic" => "Cyrl",
        "devanagari" => "Deva",
        _ => "",
    }
}

/// Whether `codeset` names UTF-8. glibc compares codesets in lower case
/// and without punctuation, so `UTF-8`, `utf8` and `UTF8` are one codeset.
fn is_utf8_codeset(codeset: &str) -> bool {
    codeset
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .eq("utf8".chars())
}

/// Whether text written under the character-type locale `name` (the value
/// of `LC_ALL`, `LC_CTYPE` or `LANG`) is UTF-8.
///
/// - A codeset in the name decides: `fr_FR.UTF-8` and `C.utf8` are UTF-8;
///   `fr_FR.ISO8859-1`, `ru_RU.KOI8-R` and `ja_JP.eucJP` are not.
/// - A name that is only a codeset says what it is: macOS sets
///   `LC_CTYPE=UTF-8`.
/// - `C`, `POSIX` and the empty name are the C locale, which is ASCII.
/// - Any other name without a codeset (`fr_FR`) means what the C library
///   of the platform takes it to mean (see the constant
///   `BARE_NAME_IS_UTF8`).
#[must_use]
pub fn is_utf8_locale(name: &str) -> bool {
    let parsed = LocaleName::parse(name);
    if let Some(codeset) = &parsed.codeset {
        return is_utf8_codeset(codeset);
    }
    let before_modifier = name.split_once('@').map_or(name, |(before, _)| before);
    if is_utf8_codeset(before_modifier) {
        return true;
    }
    if matches!(parsed.language.as_str(), "" | "c" | "posix") {
        return false;
    }
    BARE_NAME_IS_UTF8
}

mod cldr {
    //! The grouping of digits of every locale of the Unicode CLDR, as far
    //! as it differs from what the lookup would otherwise give.
    //!
    //! The table was derived on 30th November 2026 from CLDR 48.0 as ICU
    //! 78.2 carries it (Node.js 24.14.1, whose `Intl.NumberFormat` was asked
    //! for Latin digits with the extension `-u-nu-latn`, since these
    //! programs print Latin digits whatever the locale).
    //!
    //! For each of the 249 languages ICU has data for (every code of two
    //! letters, the old aliases `in`, `iw`, `ji`, `jw`, `mo`, `sh` and `tl`
    //! among them, and every code of three letters that is not an alias of
    //! another, as glibc's locale names never use those), each of the 283
    //! territories (the ISO 3166 codes that have a name, and the UN M.49
    //! areas 001, 150 and 419), and the scripts that locale modifiers choose
    //! (`Latn`, `Cyrl`, `Deva`), the separator, the sizes of the groups and
    //! the minimum grouping digits were measured by formatting test numbers.
    //! An entry was kept wherever [`lookup`] without it would give
    //! something else. The finished table was then compared with ICU for
    //! all 282,868 combinations of language, script and territory, and
    //! [`Grouping::for_locale`] itself for 353,586 POSIX locale names (each
    //! language alone and in each territory, with the codeset `UTF-8`,
    //! without a modifier and with each of `@latin`, `@cyrillic`,
    //! `@devanagari` and `@iqtelif`, and `C`, `POSIX` and unknown names),
    //! formatting 1,234, 12,345 and 1,234,567 for each: there was not a
    //! single difference.
    //!
    //! Where CLDR and a C library disagree, CLDR is followed: glibc's
    //! `es_PE` copies the full stop of `es_ES`, while CLDR groups Peruvian
    //! Spanish with commas; macOS separates Swiss German groups with U+2019,
    //! CLDR 48 with the ASCII apostrophe.
    //!
    //! To bring the table up to a later CLDR, measure it again the same way
    //! and replace the entries; the tests of the parent module check that
    //! the table is sorted and that no entry is redundant.

    use super::{Grouping, Separator};

    /// Commas between groups of three (English and the root locale).
    const COMMA: Grouping = Grouping::COMMA;
    /// Commas, the last group of three and the others of two (Indian).
    const INDIAN: Grouping = Grouping::shape(Separator::Comma, 3, 2, 1);
    /// Commas between groups of three, from six digits on (Ewe).
    const COMMA_MIN3: Grouping = Grouping::shape(Separator::Comma, 3, 3, 3);
    /// Full stops between groups of three.
    const DOT: Grouping = Grouping::shape(Separator::FullStop, 3, 3, 1);
    /// Full stops between groups of three, from five digits on.
    const DOT_MIN2: Grouping = Grouping::shape(Separator::FullStop, 3, 3, 2);
    /// No-break spaces between groups of three.
    const NBSP: Grouping = Grouping::shape(Separator::NoBreakSpace, 3, 3, 1);
    /// No-break spaces between groups of three, from five digits on.
    const NBSP_MIN2: Grouping = Grouping::shape(Separator::NoBreakSpace, 3, 3, 2);
    /// No-break spaces between groups of two (Toki Pona).
    const NBSP_PAIRS: Grouping = Grouping::shape(Separator::NoBreakSpace, 2, 2, 1);
    /// Narrow no-break spaces between groups of three.
    const NNBSP: Grouping = Grouping::shape(Separator::NarrowNoBreakSpace, 3, 3, 1);
    /// Apostrophes between groups of three.
    const APOS: Grouping = Grouping::shape(Separator::Apostrophe, 3, 3, 1);
    /// Apostrophes between groups of three, from five digits on.
    const APOS_MIN2: Grouping = Grouping::shape(Separator::Apostrophe, 3, 3, 2);
    /// Arabic commas between groups of three.
    const ARABIC: Grouping = Grouping::shape(Separator::ArabicComma, 3, 3, 1);

    /// One entry of the table: a language, a script (empty for the language
    /// in any script), a territory (empty for the language anywhere), and
    /// the grouping there.
    pub(super) type Entry = (&'static str, &'static str, &'static str, Grouping);

    /// The table: one line per language, sorted bytewise by language, then
    /// script, then territory, which [`exact`] relies on.
    #[rustfmt::skip]
    pub(super) const TABLE: &[Entry] = &[
        ("af", "", "", NBSP),
        ("agq", "", "", NBSP),
        ("ar", "", "DZ", DOT), ("ar", "", "LB", DOT), ("ar", "", "LY", DOT), ("ar", "", "MA", DOT),
        ("ar", "", "MR", DOT), ("ar", "", "TN", DOT),
        ("as", "", "", INDIAN),
        ("ast", "", "", DOT),
        ("az", "", "", DOT),
        ("ba", "", "", NBSP),
        ("bas", "", "", NBSP),
        ("be", "", "", NBSP_MIN2),
        ("bg", "", "", NBSP_MIN2),
        ("blo", "", "", NBSP),
        ("bn", "", "", INDIAN),
        ("br", "", "", NBSP),
        ("brx", "", "", INDIAN),
        ("bs", "", "", DOT),
        ("bua", "", "", NBSP),
        ("ca", "", "", DOT),
        ("ccp", "", "", INDIAN),
        ("cs", "", "", NBSP),
        ("cv", "", "", NBSP),
        ("da", "", "", DOT),
        ("de", "", "", DOT), ("de", "", "AT", NBSP), ("de", "", "CH", APOS), ("de", "", "LI", APOS),
        ("dje", "", "", NBSP),
        ("dsb", "", "", DOT),
        ("dua", "", "", NBSP),
        ("dyo", "", "", NBSP),
        ("dz", "", "", INDIAN),
        ("ee", "", "", COMMA_MIN3),
        ("el", "", "", DOT),
        ("en", "", "AT", DOT), ("en", "", "BE", DOT), ("en", "", "CH", APOS),
        ("en", "", "CZ", NBSP), ("en", "", "DD", DOT), ("en", "", "DE", DOT), ("en", "", "DK", DOT),
        ("en", "", "EE", NBSP), ("en", "", "ES", DOT), ("en", "", "FI", NBSP),
        ("en", "", "FR", NNBSP), ("en", "", "FX", NNBSP), ("en", "", "GE", NNBSP),
        ("en", "", "HU", NBSP), ("en", "", "ID", DOT), ("en", "", "IN", INDIAN),
        ("en", "", "IT", DOT), ("en", "", "LT", NBSP), ("en", "", "LV", NBSP),
        ("en", "", "NL", DOT), ("en", "", "NO", NBSP), ("en", "", "PL", DOT),
        ("en", "", "PT", NBSP), ("en", "", "RO", DOT), ("en", "", "SE", NBSP),
        ("en", "", "SI", DOT), ("en", "", "SK", NBSP), ("en", "", "UA", NBSP),
        ("en", "", "ZA", NBSP),
        ("eo", "", "", NNBSP),
        ("es", "", "", DOT_MIN2), ("es", "", "419", COMMA), ("es", "", "AR", DOT),
        ("es", "", "BO", DOT), ("es", "", "BR", COMMA), ("es", "", "BZ", COMMA),
        ("es", "", "CL", DOT), ("es", "", "CO", DOT), ("es", "", "CR", NBSP),
        ("es", "", "CU", COMMA), ("es", "", "DO", COMMA), ("es", "", "EC", DOT),
        ("es", "", "GT", COMMA), ("es", "", "HN", COMMA), ("es", "", "MX", COMMA),
        ("es", "", "NI", COMMA), ("es", "", "PA", COMMA), ("es", "", "PE", COMMA),
        ("es", "", "PR", COMMA), ("es", "", "PY", DOT), ("es", "", "SV", COMMA),
        ("es", "", "US", COMMA), ("es", "", "UY", DOT), ("es", "", "VE", DOT),
        ("et", "", "", NBSP_MIN2),
        ("eu", "", "", DOT),
        ("ewo", "", "", NBSP),
        ("ff", "", "", NBSP),
        ("fi", "", "", NBSP),
        ("fo", "", "", DOT),
        ("fr", "", "", NNBSP), ("fr", "", "CA", NBSP), ("fr", "", "LU", DOT), ("fr", "", "MA", DOT),
        ("fur", "", "", DOT),
        ("fy", "", "", DOT),
        ("gl", "", "", DOT),
        ("gsw", "", "", APOS),
        ("gu", "", "", INDIAN),
        ("hi", "", "", INDIAN),
        ("hr", "", "", DOT),
        ("hsb", "", "", DOT),
        ("hu", "", "", NBSP_MIN2),
        ("hy", "", "", NBSP_MIN2),
        ("ia", "", "", DOT_MIN2),
        ("id", "", "", DOT),
        ("ie", "", "", NBSP_MIN2),
        ("in", "", "", DOT),
        ("is", "", "", DOT),
        ("it", "", "", DOT_MIN2), ("it", "", "CH", APOS_MIN2),
        ("jgo", "", "", DOT),
        ("jv", "", "", DOT),
        ("jw", "", "", DOT),
        ("ka", "", "", NBSP_MIN2),
        ("kab", "", "", NBSP),
        ("kea", "", "", NBSP),
        ("kgp", "", "", DOT),
        ("khq", "", "", NBSP),
        ("kk", "", "", NBSP), ("kk", "", "CN", COMMA),
        ("kkj", "", "", DOT),
        ("kl", "", "", DOT),
        ("kok", "", "", INDIAN),
        ("ks", "", "", ARABIC), ("ks", "Deva", "", COMMA),
        ("ksf", "", "", NBSP),
        ("ksh", "", "", NBSP),
        ("ku", "", "", DOT), ("ku", "", "IQ", COMMA),
        ("kxv", "", "", INDIAN),
        ("ky", "", "", NBSP),
        ("lb", "", "", DOT),
        ("lij", "", "", DOT),
        ("lmo", "", "", APOS),
        ("ln", "", "", DOT),
        ("lo", "", "", DOT),
        ("lt", "", "", NBSP),
        ("lu", "", "", DOT),
        ("lv", "", "", NBSP_MIN2),
        ("mfe", "", "", NBSP),
        ("mgh", "", "", DOT),
        ("mk", "", "", DOT),
        ("ml", "", "", INDIAN),
        ("mo", "", "", DOT),
        ("mr", "", "", INDIAN),
        ("ms", "", "BN", DOT), ("ms", "", "ID", DOT),
        ("mua", "", "", DOT),
        ("nb", "", "", NBSP),
        ("nds", "", "", DOT),
        ("ne", "", "", INDIAN),
        ("nl", "", "", DOT),
        ("nmg", "", "", NBSP),
        ("nn", "", "", NBSP),
        ("nnh", "", "", DOT),
        ("no", "", "", NBSP),
        ("nqo", "", "", ARABIC),
        ("oc", "", "", NBSP),
        ("or", "", "", INDIAN),
        ("os", "", "", NBSP),
        ("pa", "", "", INDIAN), ("pa", "", "PK", COMMA),
        ("pl", "", "", NBSP_MIN2),
        ("pms", "", "", DOT),
        ("prg", "", "", NBSP),
        ("ps", "", "", DOT),
        ("pt", "", "", DOT), ("pt", "", "AO", NBSP), ("pt", "", "CH", NBSP_MIN2),
        ("pt", "", "CV", NBSP_MIN2), ("pt", "", "GQ", NBSP_MIN2), ("pt", "", "GW", NBSP_MIN2),
        ("pt", "", "LU", NBSP_MIN2), ("pt", "", "MO", NBSP_MIN2), ("pt", "", "MZ", NBSP_MIN2),
        ("pt", "", "PT", NBSP_MIN2), ("pt", "", "ST", NBSP_MIN2), ("pt", "", "TL", NBSP_MIN2),
        ("pt", "", "TP", NBSP_MIN2),
        ("qu", "", "BO", DOT),
        ("rm", "", "", NNBSP),
        ("rn", "", "", DOT),
        ("ro", "", "", DOT),
        ("ru", "", "", NBSP), ("ru", "", "UA", NBSP_MIN2),
        ("rw", "", "", DOT),
        ("sa", "", "", INDIAN),
        ("sah", "", "", NBSP),
        ("sc", "", "", DOT),
        ("scn", "", "", DOT),
        ("se", "", "", NBSP),
        ("seh", "", "", DOT),
        ("ses", "", "", NBSP),
        ("sg", "", "", DOT),
        ("sh", "", "", DOT),
        ("shi", "", "", NBSP),
        ("sk", "", "", NBSP),
        ("sl", "", "", DOT_MIN2),
        ("smn", "", "", NBSP),
        ("sq", "", "", NBSP_MIN2),
        ("sr", "", "", DOT),
        ("su", "", "", DOT),
        ("sv", "", "", NBSP),
        ("sw", "", "CD", DOT), ("sw", "", "ZR", DOT),
        ("szl", "", "", NBSP),
        ("ta", "", "", INDIAN), ("ta", "", "MY", COMMA), ("ta", "", "SG", COMMA),
        ("te", "", "", INDIAN),
        ("tg", "", "", NBSP),
        ("tk", "", "", NBSP),
        ("tn", "", "", APOS),
        ("tok", "", "", NBSP_PAIRS),
        ("tr", "", "", DOT),
        ("tt", "", "", NBSP),
        ("twq", "", "", NBSP),
        ("tyv", "", "", NBSP),
        ("tzm", "", "", NBSP),
        ("uk", "", "", NBSP),
        ("uz", "", "", NBSP), ("uz", "", "AF", DOT),
        ("vec", "", "", NNBSP),
        ("vi", "", "", DOT),
        ("vmw", "", "", DOT),
        ("wae", "", "", APOS),
        ("wo", "", "", DOT),
        ("xh", "", "", NBSP),
        ("xnr", "", "", INDIAN),
        ("yav", "", "", NBSP),
        ("yrl", "", "", DOT),
        ("zgh", "", "", NBSP),
    ];

    /// The entry for exactly this language, script and territory, if the
    /// table has one.
    pub(super) fn exact(language: &str, script: &str, territory: &str) -> Option<Grouping> {
        TABLE
            .binary_search_by(|&(entry_language, entry_script, entry_territory, _)| {
                (entry_language, entry_script, entry_territory).cmp(&(language, script, territory))
            })
            .ok()
            .map(|index| TABLE[index].3)
    }

    /// The grouping of a language, in a script and a territory (either may
    /// be empty), falling back as ICU does. With a script, the fallback
    /// runs from the language in that script and territory to the language
    /// in that script, ignoring the territory (ICU formats `es-Latn-AR` as
    /// `es`, not as `es-AR`); without one, from the language in the
    /// territory; either way then to the language alone, and finally to
    /// the root locale, [`Grouping::COMMA`].
    pub(super) fn lookup(language: &str, script: &str, territory: &str) -> Grouping {
        let specific = if script.is_empty() {
            exact(language, "", territory)
        } else {
            exact(language, script, territory).or_else(|| exact(language, script, ""))
        };
        specific
            .or_else(|| exact(language, "", ""))
            .unwrap_or(COMMA)
    }
}

// ---------------------------------------------------------------------------
// Counts, errors and verdicts in words
// ---------------------------------------------------------------------------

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

/// The report of a cleaning: each file removed (or, from a check, that
/// would be), after `verb`, one to a line, and then their count, such as
/// `removed t/a.temp` and `removed 1 file`. Each path is written by
/// [`escape_path`], so that it keeps to its own line whatever its name
/// holds (`removed t/a\nb.temp` for a name with a line feed), and a name
/// that is not valid text is shown as it is, byte by byte (`\xff`).
#[must_use]
pub fn cleaning(cleaned: &CleanOutcome, verb: &str, grouping: Grouping) -> String {
    let mut lines: Vec<String> = cleaned
        .removed
        .iter()
        .map(|path| removal(path, verb))
        .collect();
    lines.push(cleaning_count(cleaned, verb, grouping));
    lines.join("\n")
}

/// The line of one file removed (or, from a check, that would be): `verb`
/// and its path, written by [`escape_path`] (`removed t/a.temp`).
#[must_use]
pub fn removal(path: &Path, verb: &str) -> String {
    format!("{verb} {}", escape_path(path))
}

/// The last line of the report of a cleaning: `verb` and the count of the
/// files removed (or that would be), such as `removed 1 file`.
#[must_use]
pub fn cleaning_count(cleaned: &CleanOutcome, verb: &str, grouping: Grouping) -> String {
    format!(
        "{verb} {}",
        count(cleaned.files_removed(), "file", "files", grouping)
    )
}

/// Cleans the directory at `path` as [`clean_dir`](crate::clean_dir) does
/// (or, unless `remove`, checks it as [`check_clean`](crate::check_clean)
/// does), under `options`, telling `report` of each file at once, as it is
/// removed (or found removable): `clean-dir` prints each removal as it
/// happens, so that a cleaning interrupted part-way has shown what it
/// removed (a minor finding of the hostile review of 0.4.0: it printed
/// nothing until the end). The files reported are those of the outcome, in
/// its order. It stops between two entries once `stop` says so (the
/// programs' [`Interruption`]), with what it removed so far.
///
/// # Errors
///
/// As [`clean_dir`](crate::clean_dir).
pub fn clean_reporting(
    path: &Path,
    options: &Options,
    remove: bool,
    report: &mut dyn FnMut(&Path),
    stop: &dyn Fn() -> bool,
) -> crate::Result<CleanOutcome> {
    crate::remove_empty::clean_reporting(
        path,
        crate::is_junk::Judge::here(*options),
        remove,
        report,
        stop,
    )
}

/// Removes the directory at `path` as
/// [`remove_empty_dir`](crate::remove_empty_dir) does (or, unless `remove`,
/// checks it as [`check_removable`](crate::check_removable) does), under
/// `options`, stopping between two entries once `stop` says so (the
/// programs' [`Interruption`]): a removal stopped part-way is
/// [`Incomplete`](crate::JetsamError::Incomplete), with the counts of what
/// it removed.
///
/// # Errors
///
/// As [`remove_empty_dir`](crate::remove_empty_dir).
pub fn remove_stopping(
    path: &Path,
    options: &Options,
    remove: bool,
    stop: &dyn Fn() -> bool,
) -> crate::Result<RemoveOutcome> {
    crate::remove_empty::remove_stopping(path, crate::is_junk::Judge::here(*options), remove, stop)
}

/// An error with the whole chain of its causes, the counts of an
/// incomplete removal or cleaning formatted with `grouping`, and the path
/// it names written by [`escape_path`] (`path does not exist: 'a\nb'`),
/// where the library's `Display` writes it with `Path::display`.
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
    // The failures themselves are the program's to print, each on a line.
    if let JetsamError::IncompleteClean { failures, .. } = error {
        return format!(
            "cleaning met {}",
            count(failures.len(), "failure", "failures", grouping)
        );
    }
    // The library's messages do not repeat their causes (the Rust API
    // guidelines), so a person-facing message walks the chain itself:
    // "I/O error on 'x': Permission denied (os error 13)". The message is
    // the library's template with the path escaped; the causes are the
    // system's messages, or the library's own words, and name no path.
    let mut text = error.describe(&escape_path);
    let mut cause = error.source();
    while let Some(inner) = cause {
        text.push_str(": ");
        text.push_str(&inner.to_string());
        cause = inner.source();
    }
    text
}

/// What a program says, on standard error, where the unsafe option it was
/// given is suspended (see [`CleanOutcome::unsafe_suspended`] and
/// [`unsafe_suspended`]).
///
/// [`CleanOutcome::unsafe_suspended`]: crate::CleanOutcome::unsafe_suspended
pub const UNSAFE_SUSPENDED: &str = "the unsafe option is suspended: the system's list of files to rename or delete at the next restart could not be read, so only safe junk goes";

/// Whether the unsafe option, given in `options`, is suspended on this
/// system now: on Windows, where the list of the files to rename or delete
/// at the next restart cannot be read (read once more for the question; see
/// `crate::pending`); never elsewhere, and never without the option.
#[must_use]
pub fn unsafe_suspended(options: &Options) -> bool {
    options.allows_unsafe()
        && crate::remove_empty::pending_here().1 == crate::is_junk::AgeBy::Newest
}

/// Classifies the file at `path` as [`classify`] does, under `options`, and
/// says whether the unsafe option is suspended (see [`unsafe_suspended`]),
/// the list of reboot operations read once for both: what `is-junk-file`
/// answers and explains (review 2, item 7: it read the list twice).
///
/// # Errors
///
/// As [`classify`](crate::classify).
pub fn classify_suspended(path: &Path, options: &Options) -> crate::Result<(NameVerdict, bool)> {
    let (pending, age_by) = crate::remove_empty::pending_here();
    let judge = crate::is_junk::Judge::here(*options).reckoning(age_by);
    let verdict = crate::is_junk::classify_listed(path, judge, &pending)?;
    Ok((verdict, judge.unsafe_suspended()))
}

/// Says on standard error, as `program`, that the unsafe option is
/// suspended, where it is (`suspended`); says nothing otherwise.
pub fn report_suspension(program: &str, suspended: bool) {
    if suspended {
        print_message(program, UNSAFE_SUSPENDED);
    }
}

/// What an explanation adds where the unsafe option is suspended
/// (`suspended`): the clause that says so; nothing otherwise.
#[must_use]
pub fn suspension_suffix(suspended: bool) -> String {
    if suspended {
        format!("; {UNSAFE_SUSPENDED}")
    } else {
        String::new()
    }
}

/// Classifies the file at `path` as [`classify`](crate::classify) does,
/// under `options`: the verdict that [`is_junk_file`](crate::is_junk_file)
/// answers with, which `is-junk-file` prints and explains (with
/// `--unsafe`, a file that only overridable unsafe rules match is junk).
///
/// # Errors
///
/// As [`classify`](crate::classify).
pub fn classify(path: &Path, options: &Options) -> crate::Result<NameVerdict> {
    crate::is_junk::classify_here(path, *options)
}

/// A number of hours in words, in days and hours, each unit with the
/// singular or plural it needs and a zero unit left out: `30 days`,
/// `2 days`, `1 day, 12 hours`, `1 hour`.
#[must_use]
pub fn hours_in_words(hours: u64) -> String {
    let (days, hours) = (hours / 24, hours % 24);
    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{days} {}", if days == 1 { "day" } else { "days" }));
    }
    if hours > 0 || days == 0 {
        parts.push(format!(
            "{hours} {}",
            if hours == 1 { "hour" } else { "hours" }
        ));
    }
    parts.join(", ")
}

/// Explains a verdict of [`classify`] in one line: the rule that decided
/// it, its category, what the verdict means, and the rule's note.
///
/// A companion or a describer that is kept is explained by the condition
/// that would make it junk, not by a claim about what lies beside it: the
/// verdict is also given, failing closed, when what lies beside it could
/// not be examined. A file that the unsafe option makes junk is explained
/// as such: its rule is not safe, but overridable.
///
/// The explanation is that of the platform the program runs on: off macOS,
/// a `.DS_Store` or a `._NAME` is junk because only macOS reads it, and the
/// explanation says so (see [`explain_for`]).
///
/// A file in the system's list of files to rename or delete at the next
/// restart ([`PendingReboot`](NameVerdict::PendingReboot)) has no rule: it
/// is explained as kept until then, in the words of the removal's reason.
#[must_use]
pub fn explain(verdict: NameVerdict) -> String {
    explain_for(verdict, Platform::current())
}

/// Explains a verdict as [`explain`] does, for `host`, the platform it was
/// judged for (`None` for one that no rule can name): a junk verdict whose
/// companion or describer rule is protected on another platform alone says
/// that it is safe to delete here for that reason, since its note speaks of
/// the condition that keeps it there.
#[must_use]
pub fn explain_for(verdict: NameVerdict, host: Option<Platform>) -> String {
    // The verdict, not the rule alone, decides the wording: a companion's
    // rule is safe, yet a companion whose file is still there is kept.
    let aged =
        |rule: &crate::data::Rule| match (rule.junk_after_hours, rule.overridable_after_hours) {
            (Some(junk), Some(allowed)) => format!(
                "{} ({} with --unsafe)",
                hours_in_words(junk),
                hours_in_words(allowed)
            ),
            (Some(junk), None) => hours_in_words(junk),
            (None, Some(allowed)) => format!("{} with --unsafe", hours_in_words(allowed)),
            (None, None) => String::new(),
        };
    let (rule, meaning): (_, String) = match verdict {
        NameVerdict::Unlisted => return "no rule matches this name".to_owned(),
        // The same words as the removal's reason, which no rule decides.
        NameVerdict::PendingReboot => {
            return format!(
                "kept until the next restart: {}",
                crate::NonJunkReason::PendingReboot
            );
        }
        // A companion read off macOS (decision 14): junk because its file is
        // gone or junk, or because it holds no resource fork with content.
        NameVerdict::Junk(rule)
            if rule.safe && rule.fork_check.is_some() && rule.protected_on != host =>
        {
            (
                rule,
                "safe to delete here: what it accompanies is gone or is junk, or it holds no resource fork with content, and only macOS reads the rest".to_owned(),
            )
        }
        // Junk by a rule protected on another platform alone: the platform
        // rule of decision 7 made it so.
        NameVerdict::Junk(rule)
            if rule.safe && rule.protected_on.is_some() && rule.protected_on != host =>
        {
            (
                rule,
                "safe to delete here, since only macOS reads it, and it is kept there while it may be needed".to_owned(),
            )
        }
        // Junk by an unsafe rule: the unsafe option makes it so for a rule
        // that is overridable, and the file's age for a rule that judges it
        // (data schema 5).
        NameVerdict::Junk(rule) if !rule.safe && rule.overridable => (
            rule,
            "not safe to delete, but overridable, so --unsafe counts it as junk".to_owned(),
        ),
        NameVerdict::Junk(rule) if !rule.safe => (
            rule,
            format!(
                "not safe to delete while it is recent, but junk once older than {}, as it is",
                aged(rule)
            ),
        ),
        NameVerdict::Junk(rule) => (rule, "safe to delete".to_owned()),
        NameVerdict::Unsafe(rule)
            if rule.junk_after_hours.is_some() || rule.overridable_after_hours.is_some() =>
        {
            (
                rule,
                format!("not safe to delete until it is older than {}", aged(rule)),
            )
        }
        NameVerdict::Unsafe(rule) => (rule, "not safe to delete".to_owned()),
        NameVerdict::Companion(rule) => (
            rule,
            "kept until the file it accompanies is gone or is junk".to_owned(),
        ),
        NameVerdict::Describer(rule) => (
            rule,
            "kept until everything else in its folder is gone or is junk".to_owned(),
        ),
    };
    match rule.note {
        Some(note) => format!("{rule}, {}, {meaning}: {note}", rule.category),
        None => format!("{rule}, {}, {meaning}", rule.category),
    }
}

#[cfg(test)]
mod tests {
    //! Tests of the output, formatting and mapping helpers.

    use std::io;
    use std::path::PathBuf;

    use super::*;
    use crate::data::{find_directory, find_filename};
    use crate::{NonJunkReason, classify_name};

    /// A writer that refuses every write and every flush, as a pipe whose
    /// reader has gone does.
    struct Broken;

    impl Write for Broken {
        /// Refuses the bytes.
        fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }

        /// Refuses to flush.
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
    }

    /// A writer that accepts bytes into a buffer but fails to flush them,
    /// as a full disk does once the buffer is written out.
    struct FailsOnFlush(Vec<u8>);

    impl Write for FailsOnFlush {
        /// Accepts the bytes.
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        /// Fails as a full disk does.
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::StorageFull))
        }
    }

    /// An answer that can be written is written, and nothing is reported.
    #[test]
    fn answers_are_delivered() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert!(deliver("prog", "true\nwhy", &mut out, &mut err));
        assert_eq!(out, b"true\nwhy\n");
        assert_eq!(err, b"");
    }

    /// An answer that cannot be written is reported on the error stream,
    /// line by line, instead of panicking.
    #[test]
    fn undeliverable_answers_are_reported() {
        let mut err = Vec::new();
        assert!(!deliver(
            "prog",
            "removed 1 directory",
            &mut Broken,
            &mut err
        ));
        assert_eq!(
            String::from_utf8(err).expect("UTF-8"),
            "prog: cannot write to standard output: broken pipe\n\
             prog: it would have printed: removed 1 directory\n"
        );
        // A failure that only the flush reveals counts too.
        let mut err = Vec::new();
        let mut out = FailsOnFlush(Vec::new());
        assert!(!deliver("prog", "true\nwhy", &mut out, &mut err));
        assert_eq!(
            String::from_utf8(err).expect("UTF-8"),
            "prog: cannot write to standard output: no storage space\n\
             prog: it would have printed: true\n\
             prog: it would have printed: why\n"
        );
        // With both streams gone, nothing can be reported, and nothing
        // panics either.
        assert!(!deliver("prog", "x", &mut Broken, &mut Broken));
    }

    /// The parts of locale names are found and normalised.
    #[test]
    fn locale_names_are_taken_apart() {
        let parsed =
            |language: &str, script: &str, territory: &str, codeset: Option<&str>| LocaleName {
                language: language.to_owned(),
                script: script.to_owned(),
                territory: territory.to_owned(),
                codeset: codeset.map(str::to_owned),
            };
        for (name, expected) in [
            (
                "sr_RS.UTF-8@latin",
                parsed("sr", "Latn", "RS", Some("UTF-8")),
            ),
            ("uz_UZ@cyrillic", parsed("uz", "Cyrl", "UZ", None)),
            ("ks_IN@devanagari", parsed("ks", "Deva", "IN", None)),
            ("tt_RU@iqtelif", parsed("tt", "Latn", "RU", None)),
            (
                "zh_Hant_TW.UTF-8",
                parsed("zh", "Hant", "TW", Some("UTF-8")),
            ),
            ("zh_hant_tw", parsed("zh", "Hant", "TW", None)),
            ("EN-gb", parsed("en", "", "GB", None)),
            ("es_419", parsed("es", "", "419", None)),
            ("ca_ES@valencia", parsed("ca", "", "ES", None)),
            (
                "de_DE.ISO8859-15@euro",
                parsed("de", "", "DE", Some("ISO8859-15")),
            ),
            ("C.UTF-8", parsed("c", "", "", Some("UTF-8"))),
            ("POSIX", parsed("posix", "", "", None)),
            ("", parsed("", "", "", None)),
            ("en_GB_oxendict", parsed("en", "", "GB", None)),
        ] {
            assert_eq!(LocaleName::parse(name), expected, "{name}");
        }
    }

    /// The codeset of the character-type locale is recognised.
    #[test]
    fn codesets_are_recognised() {
        for name in [
            "en_GB.UTF-8",
            "en_GB.utf8",
            "en_GB.UTF8",
            "de_DE.utf-8@euro",
            "C.UTF-8",
            "UTF-8",
            "utf8",
        ] {
            assert!(is_utf8_locale(name), "{name}");
        }
        for name in [
            "fr_FR.ISO8859-1",
            "fr_FR.ISO-8859-15",
            "ru_RU.KOI8-R",
            "ja_JP.eucJP",
            "fr_FR.",
            "C",
            "POSIX",
            "",
        ] {
            assert!(!is_utf8_locale(name), "{name}");
        }
        // A name without a codeset means what the platform says.
        for name in ["fr_FR", "de_DE@euro", "fr"] {
            assert_eq!(is_utf8_locale(name), BARE_NAME_IS_UTF8, "{name}");
        }
    }

    /// The table is sorted, which the binary search needs, well formed,
    /// and free of entries that the lookup would give without them.
    #[test]
    fn the_table_is_sound() {
        let key = |entry: &cldr::Entry| (entry.0, entry.1, entry.2);
        for pair in cldr::TABLE.windows(2) {
            assert!(key(&pair[0]) < key(&pair[1]), "{pair:?}");
        }
        for entry @ (language, script, territory, grouping) in cldr::TABLE {
            assert!(
                (2..=3).contains(&language.len())
                    && language.bytes().all(|byte| byte.is_ascii_lowercase()),
                "{entry:?}"
            );
            assert!(
                script.is_empty() || LocaleName::parse(&format!("xx_{script}")).script == *script,
                "{entry:?}"
            );
            assert!(
                territory.is_empty()
                    || LocaleName::parse(&format!("xx_{territory}")).territory == *territory,
                "{entry:?}"
            );
            assert!(!grouping.ascii, "{entry:?}");
            // Without this entry the lookup would fall back to the language
            // alone (for a script or a territory) or to the root locale (for
            // a language): the entry must differ from that.
            let fallback = if script.is_empty() && territory.is_empty() {
                Grouping::COMMA
            } else {
                cldr::exact(language, "", "").unwrap_or(Grouping::COMMA)
            };
            assert_ne!(*grouping, fallback, "{entry:?} is redundant");
        }
    }

    /// Locales group as CLDR 48 says: every expectation here is the output
    /// of ICU 78.2 for the same locale with Latin digits.
    #[test]
    fn locales_group_as_cldr_says() {
        let cases = [
            ("en_GB.UTF-8", 1_234_567, "1,234,567"),
            ("C", 1_234_567, "1,234,567"),
            ("POSIX", 1_234, "1,234"),
            ("", 1_234, "1,234"),
            ("xx_YY", 1_234, "1,234"),
            ("de_DE.UTF-8", 1_234_567, "1.234.567"),
            ("de_AT", 1_234, "1\u{A0}234"),
            ("de_CH.UTF-8", 1_234_567, "1'234'567"),
            ("de_LI", 1_234, "1'234"),
            ("fr_FR.UTF-8", 1_234, "1\u{202F}234"),
            ("fr_CA", 1_234, "1\u{A0}234"),
            ("fr_CH", 1_234, "1\u{202F}234"),
            ("fr_LU", 1_234, "1.234"),
            ("it_IT", 1_234, "1234"),
            ("it_IT", 12_345, "12.345"),
            ("it_CH", 1_234, "1234"),
            ("it_CH", 12_345, "12'345"),
            ("ru_RU", 1_234, "1\u{A0}234"),
            ("ru_UA", 1_234, "1234"),
            ("ru_UA", 12_345, "12\u{A0}345"),
            ("pt_BR", 1_234, "1.234"),
            ("pt_PT", 1_234, "1234"),
            ("pt_PT", 12_345, "12\u{A0}345"),
            ("pt_AO", 1_234, "1\u{A0}234"),
            ("pt_MZ", 1_234, "1234"),
            ("pt_MZ", 12_345, "12\u{A0}345"),
            ("es_ES", 1_234, "1234"),
            ("es_ES@euro", 12_345, "12.345"),
            ("es_ES", 1_234_567, "1.234.567"),
            ("es_MX", 1_234, "1,234"),
            ("es_US", 1_234, "1,234"),
            ("es_419", 1_234, "1,234"),
            ("es_PE", 12_345, "12,345"),
            ("es_GT", 12_345, "12,345"),
            ("es_PR", 12_345, "12,345"),
            ("es_CU", 1_234, "1,234"),
            ("es_AR", 1_234, "1.234"),
            ("es_CL", 1_234, "1.234"),
            ("es_CR", 1_234, "1\u{A0}234"),
            ("es_GQ", 1_234, "1234"),
            ("es_PH", 12_345, "12.345"),
            ("pl_PL", 1_234, "1234"),
            ("pl_PL", 12_345, "12\u{A0}345"),
        ];
        for (locale, number, expected) in cases {
            assert_eq!(
                Grouping::for_locale(locale).format(number),
                expected,
                "{locale}"
            );
        }
    }

    /// More locales, among them those with minimum grouping digits, Indian
    /// grouping and scripts chosen by modifiers: again the output of ICU.
    #[test]
    fn more_locales_group_as_cldr_says() {
        let cases = [
            ("sl_SI", 1_234, "1234"),
            ("hu_HU", 1_234, "1234"),
            ("bg_BG", 1_234, "1234"),
            ("lv_LV", 1_234, "1234"),
            ("et_EE", 1_234, "1234"),
            ("be_BY", 1_234, "1234"),
            ("be_BY@latin", 1_234, "1234"),
            ("sq_AL", 1_234, "1234"),
            ("ka_GE", 1_234, "1234"),
            ("hy_AM", 1_234, "1234"),
            ("mk_MK", 1_234, "1.234"),
            ("az_AZ", 1_234, "1.234"),
            ("en_DK", 1_234, "1.234"),
            ("en_DE", 1_234, "1.234"),
            ("en_ZA", 1_234, "1\u{A0}234"),
            ("en_CH", 1_234, "1'234"),
            ("en_IN", 12_345_678, "1,23,45,678"),
            ("hi_IN", 123_456, "1,23,456"),
            ("kn_IN", 1_234_567, "1,234,567"),
            ("ne_NP", 1_234_567, "12,34,567"),
            ("or_IN", 1_234_567, "12,34,567"),
            ("as_IN", 1_234_567, "12,34,567"),
            ("pa_IN", 1_234_567, "12,34,567"),
            ("pa_PK", 1_234_567, "1,234,567"),
            ("ta_SG", 1_234_567, "1,234,567"),
            ("ee_GH", 12_345, "12345"),
            ("ee_GH", 123_456, "123,456"),
            ("tok", 12, "12"),
            ("tok", 123, "1\u{A0}23"),
            ("tok", 1_234_567, "1\u{A0}23\u{A0}45\u{A0}67"),
            ("ks_IN", 1_234, "1\u{60C}234"),
            ("ks_IN@devanagari", 1_234, "1,234"),
            ("sd_IN@devanagari", 1_234, "1,234"),
            ("sr_RS@latin", 1_234, "1.234"),
            ("sh_RS", 1_234, "1.234"),
            ("uz_UZ@cyrillic", 1_234, "1\u{A0}234"),
            ("uz_AF", 1_234, "1.234"),
            ("ar_EG", 1_234, "1,234"),
            ("ar_MA", 1_234, "1.234"),
            ("kk_CN", 1_234, "1,234"),
            ("tt_RU@iqtelif", 1_234, "1\u{A0}234"),
            ("ca_ES@valencia", 1_234, "1.234"),
            ("eo", 1_234, "1\u{202F}234"),
            ("ja_JP.UTF-8", 1_234_567, "1,234,567"),
            ("iw_IL", 1_234, "1,234"),
            ("in_ID", 1_234, "1.234"),
        ];
        for (locale, number, expected) in cases {
            assert_eq!(
                Grouping::for_locale(locale).format(number),
                expected,
                "{locale}"
            );
        }
    }

    /// Small numbers are never grouped; boundaries are exact; degenerate
    /// shapes neither loop nor panic.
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
        // The longest number there is, against an independent computation.
        assert_eq!(comma.format(usize::MAX), group_by_three(usize::MAX));
        let indian = Grouping::for_locale("en_IN");
        for (number, expected) in [
            (999, "999"),
            (1_000, "1,000"),
            (100_000, "1,00,000"),
            (1_000_000_000, "1,00,00,00,000"),
        ] {
            assert_eq!(indian.format(number), expected);
        }
        let spanish = Grouping::for_locale("es_ES");
        for (number, expected) in [(9_999, "9999"), (10_000, "10.000"), (100_000, "100.000")] {
            assert_eq!(spanish.format(number), expected);
        }
        // No grouping, a secondary size of 0 and a minimum of 0.
        assert_eq!(
            Grouping::shape(Separator::Comma, 0, 3, 1).format(1_234_567),
            "1234567"
        );
        assert_eq!(
            Grouping::shape(Separator::Comma, 3, 0, 1).format(1_234_567),
            "1,234,567"
        );
        assert_eq!(
            Grouping::shape(Separator::Comma, 3, 3, 0).format(123),
            "123"
        );
        assert_eq!(
            Grouping::shape(Separator::Comma, 3, 3, 0).format(1_234),
            "1,234"
        );
    }

    /// `number` with commas between groups of three, computed independently
    /// of [`Grouping::format`].
    fn group_by_three(number: usize) -> String {
        let digits: Vec<char> = number.to_string().chars().collect();
        let mut text = String::new();
        for (index, digit) in digits.iter().enumerate() {
            if index > 0 && (digits.len() - index).is_multiple_of(3) {
                text.push(',');
            }
            text.push(*digit);
        }
        text
    }

    /// Every separator has an ASCII stand-in, used where the output is not
    /// UTF-8.
    #[test]
    fn separators_fall_back_to_ascii() {
        for (separator, text, ascii) in [
            (Separator::Comma, ",", ","),
            (Separator::FullStop, ".", "."),
            (Separator::Apostrophe, "'", "'"),
            (Separator::NoBreakSpace, "\u{A0}", " "),
            (Separator::NarrowNoBreakSpace, "\u{202F}", " "),
            (Separator::ArabicComma, "\u{60C}", ","),
        ] {
            assert_eq!(separator.text(), text);
            assert_eq!(separator.ascii(), ascii);
            assert!(separator.ascii().is_ascii());
        }
        let french = Grouping::for_locale("fr_FR");
        assert_eq!(french.format(1_234), "1\u{202F}234");
        assert_eq!(french.in_ascii().format(1_234), "1 234");
        assert_eq!(french.in_ascii().separator, Separator::NarrowNoBreakSpace);
    }

    /// The variables are read in the POSIX order of precedence, for the
    /// numeric and the character-type categories separately.
    #[test]
    fn variables_decide_grouping_and_codeset() {
        let cases: [(&[(&str, &str)], &str); 13] = [
            (&[], "1,234"),
            (&[("LANG", "fr_FR.UTF-8")], "1\u{202F}234"),
            (&[("LANG", "fr_FR.ISO8859-1")], "1 234"),
            (&[("LANG", "ru_RU.KOI8-R")], "1 234"),
            (&[("LANG", "fr_FR.UTF-8"), ("LC_CTYPE", "C")], "1 234"),
            (
                &[("LANG", "fr_FR.ISO8859-1"), ("LC_CTYPE", "fr_FR.UTF-8")],
                "1\u{202F}234",
            ),
            (
                &[("LANG", "en_GB.UTF-8"), ("LC_NUMERIC", "de_DE.UTF-8")],
                "1.234",
            ),
            (
                &[("LC_ALL", "de_CH.UTF-8"), ("LC_NUMERIC", "fr_FR.UTF-8")],
                "1'234",
            ),
            (&[("LC_ALL", ""), ("LANG", "de_DE.UTF-8")], "1.234"),
            (
                &[("LC_ALL", "xx_YY.UTF-8"), ("LANG", "de_DE.UTF-8")],
                "1,234",
            ),
            (
                &[("LC_CTYPE", "UTF-8"), ("LC_NUMERIC", "fr_FR")],
                "1\u{202F}234",
            ),
            (&[("LC_NUMERIC", "fr_FR.UTF-8")], "1 234"),
            (&[("LC_ALL", "C.UTF-8")], "1,234"),
        ];
        for (variables, expected) in cases {
            let grouping = Grouping::from_variables(|name| {
                variables
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| OsString::from(value))
            });
            assert_eq!(grouping.format(1_234), expected, "{variables:?}");
        }
        // A name without a codeset is UTF-8 only where the platform says so.
        let bare = Grouping::from_variables(|name| (name == "LANG").then(|| "fr_FR".into()));
        assert_eq!(bare.ascii, !BARE_NAME_IS_UTF8);
    }

    /// A value that is not valid UTF-8 still decides its category: it names
    /// no locale this program knows, so it groups with commas, in ASCII.
    #[cfg(unix)]
    #[test]
    fn invalid_values_still_decide() {
        use std::os::unix::ffi::OsStringExt;
        // LANG alone would choose German grouping; LC_ALL, set but not
        // valid UTF-8, decides first.
        let variables = [
            ("LC_ALL", OsString::from_vec(vec![0xFF])),
            ("LANG", OsString::from("de_DE.UTF-8")),
        ];
        let grouping = Grouping::from_variables(|name| {
            variables
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.clone())
        });
        assert_eq!(grouping, Grouping::COMMA.in_ascii());
    }

    /// The same on Windows, where an unpaired surrogate is not valid UTF-8.
    #[cfg(windows)]
    #[test]
    fn invalid_values_still_decide() {
        use std::os::windows::ffi::OsStringExt;
        // LANG alone would choose German grouping; LC_ALL, set but not
        // valid UTF-16, decides first.
        let variables = [
            ("LC_ALL", OsString::from_wide(&[0xD800])),
            ("LANG", OsString::from("de_DE.UTF-8")),
        ];
        let grouping = Grouping::from_variables(|name| {
            variables
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.clone())
        });
        assert_eq!(grouping, Grouping::COMMA.in_ascii());
    }

    /// The environment of the process is read through the same rules.
    #[test]
    fn environment_is_read() {
        assert_eq!(
            Grouping::from_environment(),
            Grouping::from_variables(|name| std::env::var_os(name))
        );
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
        let french = Grouping::for_locale("fr_FR.UTF-8");
        assert_eq!(outcome(removed, french), "1 directory, 1\u{202F}234 files");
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
        // A cleaning that met failures: their count, grouped, and status 3.
        let failures: Vec<_> = (0..1_234)
            .map(|_| JetsamError::NotFound(PathBuf::from("z")))
            .collect();
        let incomplete = JetsamError::IncompleteClean {
            cleaned: CleanOutcome::default(),
            failures,
        };
        assert_eq!(
            render_error(&incomplete, comma),
            "cleaning met 1,234 failures"
        );
        assert_eq!(exit_code(&incomplete), exit::INCOMPLETE);
        let one = JetsamError::IncompleteClean {
            cleaned: CleanOutcome::default(),
            failures: vec![JetsamError::NotFound(PathBuf::from("z"))],
        };
        assert_eq!(render_error(&one, comma), "cleaning met 1 failure");
    }

    /// The path that an error names is escaped in the programs' rendering,
    /// the error's own and that of the error that stopped a removal, while
    /// the library's `Display` keeps it as it is; the causes are untouched.
    #[test]
    fn errors_escape_their_paths() {
        let comma = Grouping::COMMA;
        let forged = JetsamError::NotFound(PathBuf::from("a\nb\x1b[2J"));
        assert_eq!(
            render_error(&forged, comma),
            r"path does not exist: 'a\nb\x1b[2J'"
        );
        assert_eq!(forged.to_string(), "path does not exist: 'a\nb\x1b[2J'");
        let refusal = JetsamError::ContainsNonJunk {
            path: PathBuf::from("t/\r.py"),
            reason: NonJunkReason::Unlisted,
        };
        let stopped = JetsamError::Incomplete {
            removed: RemoveOutcome::default(),
            source: Box::new(refusal),
        };
        assert_eq!(
            render_error(&stopped, comma),
            r"removal stopped after removing 0 directories, 0 files: found non-junk entry 't/\r.py': its name matches no junk rule"
        );
        let failure = JetsamError::Io {
            path: PathBuf::from("x\ty"),
            source: io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
        };
        assert_eq!(
            render_error(&failure, comma),
            r"I/O error on 'x\ty': denied"
        );
    }

    /// A cleaning is reported file by file, and then by its count.
    #[test]
    fn cleanings_are_reported_file_by_file() {
        let comma = Grouping::COMMA;
        assert_eq!(
            cleaning(&CleanOutcome::default(), "removed", comma),
            "removed 0 files"
        );
        let mut cleaned = CleanOutcome {
            removed: vec![PathBuf::from("t/a.temp")],
            ..CleanOutcome::default()
        };
        assert_eq!(
            cleaning(&cleaned, "would remove", comma),
            "would remove t/a.temp\nwould remove 1 file"
        );
        cleaned.removed = (0..1_000)
            .map(|index| PathBuf::from(format!("t/{index}.temp")))
            .collect();
        let report = cleaning(&cleaned, "removed", comma);
        assert_eq!(report.lines().count(), 1_001);
        assert!(report.starts_with("removed t/0.temp\nremoved t/1.temp\n"));
        assert!(report.ends_with("\nremoved t/999.temp\nremoved 1,000 files"));
        // A name with a line feed keeps to its line, escaped.
        cleaned.removed = vec![PathBuf::from("t/a\nb.temp")];
        let report = cleaning(&cleaned, "removed", comma);
        assert_eq!(report, "removed t/a\\nb.temp\nremoved 1 file");
        assert_eq!(report.lines().count(), 2);
        assert_eq!(
            removal(Path::new("t/a\nb.temp"), "removed"),
            "removed t/a\\nb.temp"
        );
        assert_eq!(
            cleaning_count(&cleaned, "would remove", comma),
            "would remove 1 file"
        );
    }

    /// The hook of `clean-dir` is told of each file as it goes, in the order
    /// of the outcome, by the check and by the cleaning.
    #[test]
    fn cleanings_report_each_file_as_it_goes() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let root = dir.path().join("t");
        std::fs::create_dir(&root).expect("create the folder");
        for name in ["a.temp", "b.temp", "keep.txt"] {
            std::fs::write(root.join(name), b"").expect("create a file");
        }
        for remove in [false, true] {
            let mut told = Vec::new();
            let cleaned = clean_reporting(
                &root,
                &Options::new(),
                remove,
                &mut |path| {
                    told.push(path.to_path_buf());
                },
                &|| false,
            )
            .expect("cleaned");
            assert_eq!(told, cleaned.removed);
            assert_eq!(told, [root.join("a.temp"), root.join("b.temp")]);
        }
        assert!(root.join("keep.txt").exists() && !root.join("a.temp").exists());
    }

    /// A walk told to stop before its first entry stops there, on every
    /// platform: the check and the cleaning return what they found or
    /// removed (nothing), telling the hook of nothing, and leave every file;
    /// the check and the removal of a folder are refused as interrupted,
    /// leaving it whole. The programs' signals reach these paths only where
    /// a test can send one (Unix, in `tests/cli.rs`); here every platform,
    /// Windows included, runs them.
    #[test]
    fn walks_told_to_stop_stop_before_their_first_entry() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let root = dir.path().join("t");
        std::fs::create_dir(&root).expect("create the folder");
        std::fs::write(root.join("a.temp"), b"").expect("create a file");
        for remove in [false, true] {
            let mut told = Vec::new();
            let cleaned = clean_reporting(
                &root,
                &Options::new(),
                remove,
                &mut |path| {
                    told.push(path.to_path_buf());
                },
                &|| true,
            )
            .expect("a cleaning that stopped is no failure");
            assert!(cleaned.removed.is_empty(), "{remove}: {cleaned:?}");
            assert!(told.is_empty(), "{remove}: {told:?}");
            let refused = remove_stopping(&root, &Options::new(), remove, &|| true)
                .expect_err("a removal that stopped is refused");
            match refused {
                JetsamError::Io { source, .. } => {
                    assert_eq!(source.kind(), io::ErrorKind::Interrupted, "{remove}");
                }
                other => panic!("{remove}: an interruption, not {other:?}"),
            }
        }
        assert!(root.join("a.temp").exists(), "nothing removed");
    }

    /// A program that no signal stopped ends with its own status; one that a
    /// signal stopped, with the signal's, as shells give it.
    #[test]
    fn interruptions_end_with_the_status_of_their_signal() {
        let calm = Interruption::default();
        assert_eq!((calm.signal(), calm.stop()), (None, false));
        assert_eq!(
            finish("clean-dir", exit::INCOMPLETE, &calm),
            exit::INCOMPLETE
        );
        for (signal, status) in [(2, 130), (15, 143), (1, 129)] {
            let stopped = Interruption::default();
            stopped
                .received
                .store(signal, std::sync::atomic::Ordering::SeqCst);
            let signal = i32::try_from(signal).expect("a signal");
            assert_eq!((stopped.signal(), stopped.stop()), (Some(signal), true));
            assert_eq!(finish("clean-dir", exit::POSITIVE, &stopped), status);
        }
        assert_eq!(exit::interrupted(200), 255);
        assert_eq!(exit::interrupted(-1), 128);
        assert_eq!(
            interrupted_message(2),
            "interrupted by signal 2: stopped part-way; only junk was removed"
        );
        // Watched, the signals change nothing until one comes.
        assert_eq!(Interruption::watch().signal(), None);
    }

    /// The refusals added with describers and unsafe ancestors read as
    /// sentences, and map to the status of a refusal.
    #[test]
    fn new_refusals_render_and_map() {
        let comma = Grouping::COMMA;
        let companion = classify_name("._photo.jpg").rule().expect("a rule");
        let accompanies = JetsamError::ContainsNonJunk {
            path: PathBuf::from("t/._photo.jpg"),
            reason: NonJunkReason::Accompanies(companion),
        };
        assert_eq!(
            render_error(&accompanies, comma),
            "found non-junk entry 't/._photo.jpg': pattern \"._*\" makes it the companion of a file that is there and is not junk, whose metadata it holds"
        );
        assert_eq!(exit_code(&accompanies), exit::NEGATIVE);
        let trashes = find_directory(".Trashes").expect("listed");
        let inside = JetsamError::ContainsNonJunk {
            path: PathBuf::from("V/.Trashes/501"),
            reason: NonJunkReason::InsideUnsafe(trashes),
        };
        let text = render_error(&inside, comma);
        assert!(
            text.starts_with(
                "found non-junk entry 'V/.Trashes/501': it lies inside a directory listed as not safe to delete (directory name \".Trashes\"): "
            ),
            "{text}"
        );
        assert_eq!(exit_code(&inside), exit::NEGATIVE);
    }

    /// The classification of a file and the suspension of the unsafe option
    /// are had from one reading of the list: the verdict that `classify`
    /// gives, and no suspension, given the option or not, the list empty
    /// (as every test of the crate sees the system's; see
    /// `crate::pending::read_here`) on every platform.
    #[test]
    fn classifications_say_whether_the_option_is_suspended() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let file = dir.path().join("report.bak");
        std::fs::write(&file, b"").expect("create a file");
        for options in [Options::new(), Options::new().allow_unsafe(true)] {
            let (verdict, suspended) = classify_suspended(&file, &options).expect("classified");
            assert_eq!(verdict, classify(&file, &options).expect("classified"));
            assert!(!suspended);
            assert!(!unsafe_suspended(&options));
        }
        assert!(classify_suspended(&dir.path().join("missing"), &Options::new()).is_err());
    }

    /// A suspended unsafe option is said, on standard error and in an
    /// explanation; nothing is said of one that is not suspended; the option
    /// is never suspended without being given, nor, the list empty (as every
    /// test of the crate sees the system's), given.
    #[test]
    fn suspensions_are_said() {
        assert_eq!(suspension_suffix(false), "");
        assert_eq!(suspension_suffix(true), format!("; {UNSAFE_SUSPENDED}"));
        report_suspension("jetsam-test", false);
        report_suspension("jetsam-test", true);
        assert!(!unsafe_suspended(&Options::new()));
        assert!(!unsafe_suspended(&Options::new().allow_unsafe(true)));
    }

    /// Verdicts explain themselves, with and without notes.
    #[test]
    fn verdicts_are_explained() {
        assert_eq!(explain(NameVerdict::Unlisted), "no rule matches this name");
        // A file in the list of reboot operations: no rule, the reason's words.
        assert_eq!(
            explain(NameVerdict::PendingReboot),
            "kept until the next restart: it is named in the system's list of files to rename or delete at the next restart"
        );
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
        // .tmp is listed, but not as safe while it is recent: after a crash it
        // can hold the only copy of a document.
        let tmp = explain(classify_name("~WRD0001.tmp"));
        assert!(
            tmp.starts_with("extension \"tmp\", temp, not safe to delete until it is older than 30 days (2 days with --unsafe): "),
            "{tmp}"
        );
        let mut rule = *classify_name("a.temp").rule().expect("a rule");
        rule.note = None;
        let leaked: &'static crate::data::Rule = Box::leak(Box::new(rule));
        assert_eq!(
            explain(NameVerdict::Junk(leaked)),
            "extension \"temp\", temp, safe to delete"
        );
    }

    /// A companion or describer that is kept is explained by the condition
    /// that would make it junk; one that is junk, as safe to delete.
    #[test]
    fn conditional_verdicts_are_explained() {
        let describer = find_filename(".DS_Store").expect("listed");
        let kept = explain(NameVerdict::Describer(describer));
        assert!(
            kept.starts_with(
                "file name \".DS_Store\", os-metadata, kept until everything else in its folder is gone or is junk: "
            ),
            "{kept}"
        );
        let gone = explain_for(NameVerdict::Junk(describer), Some(Platform::MacOs));
        assert!(
            gone.starts_with("file name \".DS_Store\", os-metadata, safe to delete: "),
            "{gone}"
        );
        // Off macOS the platform rule made it junk, and says so.
        let elsewhere = explain_for(NameVerdict::Junk(describer), None);
        assert!(
            elsewhere.starts_with(
                "file name \".DS_Store\", os-metadata, safe to delete here, since only macOS reads it, and it is kept there while it may be needed: "
            ),
            "{elsewhere}"
        );
        assert_eq!(
            explain(NameVerdict::Junk(describer)),
            explain_for(NameVerdict::Junk(describer), Platform::current())
        );
        // A companion read off macOS says why it goes.
        let companion = classify_name("._photo.jpg").rule().expect("a rule");
        assert!(
            explain_for(NameVerdict::Junk(companion), None).starts_with(
                "pattern \"._*\", os-metadata, safe to delete here: what it accompanies is gone or is junk, or it holds no resource fork with content, and only macOS reads the rest: "
            )
        );
        assert!(
            explain_for(NameVerdict::Junk(companion), Some(Platform::MacOs))
                .starts_with("pattern \"._*\", os-metadata, safe to delete: ")
        );
        // A .tmp file says by what age it is junk, young or old.
        let tmp = classify_name("x.tmp").rule().expect("a rule");
        let note = tmp.note.expect("a note");
        assert_eq!(
            explain(NameVerdict::Unsafe(tmp)),
            format!(
                "extension \"tmp\", temp, not safe to delete until it is older than 30 days (2 days with --unsafe): {note}"
            )
        );
        assert_eq!(
            explain(NameVerdict::Junk(tmp)),
            format!(
                "extension \"tmp\", temp, not safe to delete while it is recent, but junk once older than 30 days (2 days with --unsafe), as it is: {note}"
            )
        );
        let mut one_sided = *tmp;
        one_sided.overridable_after_hours = None;
        let leaked: &'static crate::data::Rule = Box::leak(Box::new(one_sided));
        assert!(explain(NameVerdict::Unsafe(leaked)).contains("older than 30 days:"));
        let mut other_side = *tmp;
        other_side.junk_after_hours = None;
        let leaked: &'static crate::data::Rule = Box::leak(Box::new(other_side));
        assert!(explain(NameVerdict::Unsafe(leaked)).contains("older than 2 days with --unsafe:"));
        let mut neither = *tmp;
        neither.junk_after_hours = None;
        neither.overridable_after_hours = None;
        let leaked: &'static crate::data::Rule = Box::leak(Box::new(neither));
        assert!(explain(NameVerdict::Junk(leaked)).contains("older than , as it is"));
        for (hours, words) in [
            (720, "30 days"),
            (48, "2 days"),
            (36, "1 day, 12 hours"),
            (25, "1 day, 1 hour"),
            (24, "1 day"),
            (1, "1 hour"),
            (0, "0 hours"),
        ] {
            assert_eq!(hours_in_words(hours), words);
        }
        // A file that the unsafe option makes junk says so.
        let backup = classify_name("x.bak").rule().expect("a rule");
        assert_eq!(
            explain(NameVerdict::Junk(backup)),
            format!(
                "extension \"bak\", backup, not safe to delete, but overridable, so --unsafe counts it as junk: {}",
                backup.note.expect("a note")
            )
        );
        let companion = classify_name("._photo.jpg").rule().expect("a rule");
        let kept = explain(NameVerdict::Companion(companion));
        assert!(
            kept.starts_with(
                "pattern \"._*\", os-metadata, kept until the file it accompanies is gone or is junk: "
            ),
            "{kept}"
        );
    }

    /// The version text carries the licence and the disclaimer, and so does
    /// the end of the long help.
    #[test]
    fn version_text_carries_the_licence() {
        assert!(VERSION.starts_with(env!("CARGO_PKG_VERSION")));
        let long = with_licence("Exit status:");
        assert!(long.starts_with("Exit status:\n\n"));
        for text in [VERSION, AFTER_HELP, long.as_str()] {
            assert!(text.contains("GNU GPL version 3 or later"));
            assert!(text.contains("There is NO WARRANTY"));
        }
    }
}
