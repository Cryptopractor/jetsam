/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The policy on unsafe code, enforced: unsafe code is denied throughout the
 * crate, and allowed in one audited Windows module alone.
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

//! The policy on unsafe code, enforced by a test rather than by convention.
//!
//! jetsam calls the Windows system directly in one module,
//! `src/remove_empty/windows/system.rs`, which alone may hold unsafe code.
//! The compiler cannot enforce "one file": `unsafe_code = "forbid"` admits no
//! exception at all, so the crate sets `deny`, and under `deny` any file
//! could allow unsafe code again with one attribute (`#![allow(unsafe_code)]`,
//! `#[expect(unsafe_code)]`, or the same inside `cfg_attr`), and every other
//! gate would still pass. These tests close that gap:
//!
//! - every Rust source of the package but that one module holds neither the
//!   keyword `unsafe` nor the lint name `unsafe_code` in its code (comments
//!   and string literals, where both words may be discussed, are set aside
//!   by a small tokeniser that knows Rust's comments, strings, raw strings
//!   and character literals);
//! - the manifest keeps `unsafe_code` at `deny` (or `forbid`), and keeps
//!   Clippy's two lints that make every unsafe block carry a `SAFETY`
//!   argument and make one unsafe operation;
//! - the one module does hold unsafe code and its allowance, so that a
//!   tokeniser that saw nothing could not pass these tests vacuously.
//!
//! The tests read the sources from the package's own folder, so they run on
//! every platform, and with the published crate's tests too.

use std::fs;
use std::path::{Path, PathBuf};

/// The one module that may hold unsafe code, relative to the package root,
/// with `/` as its separator.
const ALLOWED: &str = "src/remove_empty/windows/system.rs";

/// The folder of the package (where `Cargo.toml` is).
fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every Rust source of the package: the build script and every `.rs` file
/// under `src/` and `tests/`, as paths relative to the package root with `/`
/// as the separator, sorted.
fn sources() -> Vec<String> {
    /// Adds the `.rs` files under `dir` (relative to the root) to `found`.
    fn walk(root: &Path, dir: &Path, found: &mut Vec<String>) {
        let entries = fs::read_dir(root.join(dir)).expect("list a source folder");
        for entry in entries {
            let entry = entry.expect("read a source folder's entry");
            let relative = dir.join(entry.file_name());
            if entry.file_type().expect("read an entry's type").is_dir() {
                walk(root, &relative, found);
            } else if relative
                .extension()
                .is_some_and(|extension| extension == "rs")
            {
                let parts: Vec<String> = relative
                    .components()
                    .map(|part| part.as_os_str().to_string_lossy().into_owned())
                    .collect();
                found.push(parts.join("/"));
            }
        }
    }
    let root = root();
    let mut found = vec!["build.rs".to_owned()];
    for dir in ["src", "tests"] {
        walk(&root, Path::new(dir), &mut found);
    }
    found.sort();
    found
}

/// The identifiers and keywords of `source`, in order, with its comments,
/// string literals and character literals set aside.
///
/// A tokeniser for this policy alone, not for Rust in general: it knows
/// line comments and nested block comments (doc comments included), string
/// literals with their escapes and their byte and C forms, raw strings with
/// any number of `#`, and character literals as against lifetimes. Anything
/// else (numbers, punctuation) only separates the words it returns.
fn words(source: &str) -> Vec<String> {
    let chars: Vec<char> = source.chars().collect();
    let mut found = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let here = chars[at];
        let next = chars.get(at + 1).copied();
        if here == '/' && next == Some('/') {
            // A line comment, doc comments included: to the end of the line.
            while at < chars.len() && chars[at] != '\n' {
                at += 1;
            }
        } else if here == '/' && next == Some('*') {
            at = past_block_comment(&chars, at);
        } else if here == '"' {
            at = past_string(&chars, at + 1);
        } else if here == '\'' {
            at = past_quote(&chars, at);
        } else if here.is_alphabetic() || here == '_' {
            let start = at;
            while at < chars.len() && (chars[at].is_alphanumeric() || chars[at] == '_') {
                at += 1;
            }
            let word: String = chars[start..at].iter().collect();
            // A prefix of a literal: r"..", r#".."#, b"..", br".." and c"..".
            match (word.as_str(), chars.get(at).copied()) {
                ("r" | "br" | "cr", Some('"' | '#')) => at = past_raw_string(&chars, at),
                ("b" | "c", Some('"')) => at = past_string(&chars, at + 1),
                ("b", Some('\'')) => at = past_quote(&chars, at),
                _ => found.push(word),
            }
        } else {
            at += 1;
        }
    }
    found
}

/// The position just past the block comment that starts at `at`, comments
/// nested within it included (to the end of the text if it never ends).
fn past_block_comment(chars: &[char], mut at: usize) -> usize {
    let mut depth = 0_usize;
    while at < chars.len() {
        match (chars[at], chars.get(at + 1).copied()) {
            ('/', Some('*')) => {
                depth += 1;
                at += 2;
            }
            ('*', Some('/')) => {
                depth -= 1;
                at += 2;
                if depth == 0 {
                    return at;
                }
            }
            _ => at += 1,
        }
    }
    at
}

/// The position just past the string literal whose contents start at `at`
/// (just after its opening quote), its escapes included.
fn past_string(chars: &[char], mut at: usize) -> usize {
    while at < chars.len() {
        match chars[at] {
            '\\' => at += 2,
            '"' => return at + 1,
            _ => at += 1,
        }
    }
    at
}

/// The position just past the raw string whose `#` marks (if any) start at
/// `at`, just after its `r` prefix: it ends at a quote followed by as many
/// `#` as opened it, and holds no escapes.
fn past_raw_string(chars: &[char], mut at: usize) -> usize {
    let mut hashes = 0;
    while chars.get(at) == Some(&'#') {
        hashes += 1;
        at += 1;
    }
    // The opening quote (a lone `r#` is a raw identifier, which this policy
    // reads as the word that follows it: nothing is set aside).
    if chars.get(at) != Some(&'"') {
        return at;
    }
    at += 1;
    while at < chars.len() {
        if chars[at] == '"' && (1..=hashes).all(|offset| chars.get(at + offset) == Some(&'#')) {
            return at + 1 + hashes;
        }
        at += 1;
    }
    at
}

/// The position just past the quote that starts at `at`: past a character
/// literal (`'a'`, `'\n'`, `'\u{1F600}'`, `'"'`), or just past the quote
/// alone when it opens a lifetime or a label (`'a`, `'static`), whose name
/// is then read as a word.
fn past_quote(chars: &[char], at: usize) -> usize {
    match chars.get(at + 1) {
        Some('\\') => {
            // An escape: past the backslash and the character it escapes
            // (which may itself be a quote, as in '\''), to the closing quote.
            let mut end = at + 3;
            while end < chars.len() && chars[end] != '\'' {
                end += 1;
            }
            end + 1
        }
        Some(_) if chars.get(at + 2) == Some(&'\'') => at + 3,
        _ => at + 1,
    }
}

/// No Rust source of the package but the one Windows module holds unsafe
/// code, or an attribute that would allow it.
#[test]
fn unsafe_code_lives_in_one_module() {
    let mut offenders = Vec::new();
    for source in sources() {
        if source == ALLOWED {
            continue;
        }
        let text = fs::read_to_string(root().join(&source)).expect("read a source");
        for word in words(&text) {
            if word == "unsafe" || word == "unsafe_code" {
                offenders.push(format!("{source}: `{word}`"));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "unsafe code, or an allowance of it, outside {ALLOWED}:\n{}",
        offenders.join("\n")
    );
}

/// The one module holds unsafe code and allows it: the search above sees
/// what it looks for, so its silence elsewhere means something.
#[test]
fn the_one_module_is_seen() {
    assert!(sources().iter().any(|source| source == ALLOWED));
    let text = fs::read_to_string(root().join(ALLOWED)).expect("read the module");
    let found = words(&text);
    assert!(found.iter().any(|word| word == "unsafe"));
    assert!(found.iter().any(|word| word == "unsafe_code"));
}

/// The manifest denies unsafe code (or forbids it), and keeps Clippy's
/// lints on the form of every unsafe block.
#[test]
fn the_manifest_denies_unsafe_code() {
    let text = fs::read_to_string(root().join("Cargo.toml")).expect("read the manifest");
    let manifest: toml::Table = text.parse().expect("a valid manifest");
    let level = |table: &str, lint: &str| -> Option<String> {
        let value = manifest.get("lints")?.get(table)?.get(lint)?;
        // A lint is either a level, or a table with a level and a priority.
        value
            .as_str()
            .or_else(|| value.get("level")?.as_str())
            .map(ToOwned::to_owned)
    };
    // The variable is not named after the lint: this file is scanned too,
    // and the lint's name may appear in its code nowhere at all.
    let denial = level("rust", "unsafe_code");
    assert!(
        matches!(denial.as_deref(), Some("deny" | "forbid")),
        "unsafe_code is {denial:?}"
    );
    for lint in [
        "undocumented_unsafe_blocks",
        "multiple_unsafe_ops_per_block",
    ] {
        let found = level("clippy", lint);
        assert!(
            matches!(found.as_deref(), Some("deny" | "forbid")),
            "{lint} is {found:?}"
        );
    }
}

/// The tokeniser sets aside what it must, and keeps what it must.
#[test]
fn the_tokeniser_reads_rust() {
    let cases: [(&str, &[&str]); 12] = [
        ("fn f() {}", &["fn", "f"]),
        ("// unsafe\nlet x", &["let", "x"]),
        ("/// unsafe_code\nfn g", &["fn", "g"]),
        ("/* a /* unsafe */ b */ c", &["c"]),
        ("let s = \"unsafe \\\" unsafe\"; t", &["let", "s", "t"]),
        ("r#\"unsafe \" unsafe\"# u", &["u"]),
        ("r\"unsafe\" v", &["v"]),
        ("b\"unsafe\" br#\"unsafe\"# c\"unsafe\" w", &["w"]),
        ("let q = '\"'; unsafe { }", &["let", "q", "unsafe"]),
        (
            "fn h<'a>(x: &'a str) {}",
            &["fn", "h", "a", "x", "a", "str"],
        ),
        ("let e = '\\u{1F600}'; b'x' y", &["let", "e", "y"]),
        ("#![allow(\n    unsafe_code,\n)]", &["allow", "unsafe_code"]),
    ];
    for (source, expected) in cases {
        assert_eq!(words(source), *expected, "{source:?}");
    }
    // Unterminated forms read to the end, finding nothing more.
    for source in ["/* unsafe", "\"unsafe", "r#\"unsafe", "'\\"] {
        assert!(words(source).is_empty(), "{source:?}");
    }
    // A raw identifier is read as the word that follows it, and an escaped
    // quote does not end a character literal.
    assert_eq!(words("r#type"), ["type"]);
    assert_eq!(words("let k = '\\''; z"), ["let", "k", "z"]);
}
