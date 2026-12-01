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
//!   and character literals); every Rust source means every `.rs` file in
//!   the package's folder, wherever it lies (hidden folders and `target/`
//!   aside), not the conventional folders alone;
//! - code pulled in from elsewhere is held to the same rule: a module whose
//!   file a `#[path]` attribute names, and the text that `include!` pulls
//!   in, must be a source that the first test reads, or the tables that
//!   the build script generates (`$OUT_DIR/junk_data.rs`), which are read
//!   too; any other `#[path]` or `include!` fails (finding TP14 of the final
//!   review: a module included from `examples/`, `data/` or `OUT_DIR` was
//!   never read);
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

/// The generated tables, which `src/data.rs` includes from the folder of
/// the build script's output.
const GENERATED: &str = concat!(env!("OUT_DIR"), "/junk_data.rs");

/// Every Rust source of the package: every `.rs` file in the package's
/// folder and below, as paths relative to the package root with `/` as the
/// separator, sorted. Two kinds of folder are left out: `target/` at the
/// root (the build's output, the generated tables being read on their own:
/// see [`GENERATED`]), and hidden folders (`.git`, and the folders of tools
/// and agents), which no source of the package can reach unless a
/// `#[path]` or an `include!` names a file in them, which
/// [`included_code_is_read_too`] refuses.
fn sources() -> Vec<String> {
    /// Adds the `.rs` files under `dir` (relative to the root) to `found`.
    fn walk(root: &Path, dir: &Path, found: &mut Vec<String>) {
        let entries = fs::read_dir(root.join(dir)).expect("list a source folder");
        for entry in entries {
            let entry = entry.expect("read a source folder's entry");
            let name = entry.file_name();
            let relative = dir.join(&name);
            if entry.file_type().expect("read an entry's type").is_dir() {
                let hidden = name.to_string_lossy().starts_with('.');
                let output = dir.as_os_str().is_empty() && name == "target";
                if !hidden && !output {
                    walk(root, &relative, found);
                }
            } else if relative
                .extension()
                .is_some_and(|extension| extension == "rs")
            {
                found.push(slashed(&relative));
            }
        }
    }
    let mut found = Vec::new();
    walk(&root(), Path::new(""), &mut found);
    found.sort();
    found
}

/// `relative`, a path within the package, with `/` as its separator, and
/// `.` and `..` resolved (a path that leaves the package keeps its leading
/// `..`, and so names no source).
fn slashed(relative: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for part in relative.components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir if parts.last().is_some_and(|last| last != "..") => {
                parts.pop();
            }
            other => parts.push(other.as_os_str().to_string_lossy().into_owned()),
        }
    }
    parts.join("/")
}

/// A token of Rust code, as the policy reads it: a word (an identifier or a
/// keyword), the contents of a string literal (byte, C and raw strings
/// included), or a character of punctuation. Comments, whitespace, numbers'
/// digits and character literals are set aside.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// An identifier or a keyword.
    Word(String),
    /// The contents of a string literal, escapes left as they are written.
    Text(String),
    /// A character of punctuation.
    Mark(char),
}

/// The identifiers and keywords of `source`, in order, with its comments,
/// string literals and character literals set aside (see [`tokens`]).
fn words(source: &str) -> Vec<String> {
    tokens(source)
        .into_iter()
        .filter_map(|token| match token {
            Token::Word(word) => Some(word),
            _ => None,
        })
        .collect()
}

/// The tokens of `source`, in order (see [`Token`]).
///
/// A tokeniser for this policy alone, not for Rust in general: it knows
/// line comments and nested block comments (doc comments included), string
/// literals with their escapes and their byte and C forms, raw strings with
/// any number of `#`, and character literals as against lifetimes. Digits
/// and whitespace only separate the tokens it returns.
fn tokens(source: &str) -> Vec<Token> {
    let chars: Vec<char> = source.chars().collect();
    let text = |from: usize, to: usize| -> String { chars[from..to].iter().collect() };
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
            let end = past_string(&chars, at + 1);
            found.push(Token::Text(text(at + 1, end.saturating_sub(1).max(at + 1))));
            at = end;
        } else if here == '\'' {
            at = past_quote(&chars, at);
        } else if here.is_alphabetic() || here == '_' {
            let start = at;
            while at < chars.len() && (chars[at].is_alphanumeric() || chars[at] == '_') {
                at += 1;
            }
            let word = text(start, at);
            // A prefix of a literal: r"..", r#".."#, b"..", br".." and c"..".
            match (word.as_str(), chars.get(at).copied()) {
                ("r" | "br" | "cr", Some('"' | '#')) => {
                    let hashes = chars[at..].iter().take_while(|&&c| c == '#').count();
                    let end = past_raw_string(&chars, at);
                    if chars.get(at + hashes) == Some(&'"') {
                        let inner_end = end.saturating_sub(1 + hashes).max(at + hashes + 1);
                        found.push(Token::Text(text(at + hashes + 1, inner_end)));
                    }
                    at = end;
                }
                ("b" | "c", Some('"')) => {
                    let end = past_string(&chars, at + 1);
                    found.push(Token::Text(text(at + 1, end.saturating_sub(1).max(at + 1))));
                    at = end;
                }
                ("b", Some('\'')) => at = past_quote(&chars, at),
                _ => found.push(Token::Word(word)),
            }
        } else {
            if !here.is_whitespace() && !here.is_ascii_digit() {
                found.push(Token::Mark(here));
            }
            at += 1;
        }
    }
    found
}

/// What a source pulls in from another file: the files that its `#[path]`
/// attributes and its `include!` macros name, as paths relative to the
/// package root (see [`slashed`]), the generated tables as [`GENERATED`],
/// and `Err` with a description for a form this policy does not know
/// (which it therefore refuses).
///
/// `source` is the text of the file at `file`, relative to the package
/// root; a path in either form is relative to that file's folder, as Rust
/// reads it there (for `#[path]` on a module declared in a file, and for
/// `include!`).
fn pulled_in(file: &str, source: &str) -> Vec<Result<String, String>> {
    let folder = Path::new(file).parent().unwrap_or(Path::new(""));
    let relative = |named: &str| slashed(&folder.join(named));
    let found = tokens(source);
    let mut pulled = Vec::new();
    // How deep within an attribute (#[...] or #![...]) the walk is: 0 outside.
    let mut depth = 0_usize;
    for (at, token) in found.iter().enumerate() {
        let ahead = |offset: usize| found.get(at + offset);
        match token {
            Token::Mark('#') if depth == 0 => {
                let bang = ahead(1) == Some(&Token::Mark('!'));
                if ahead(1 + usize::from(bang)) == Some(&Token::Mark('[')) {
                    // The bracket itself is counted when the walk reaches it.
                    depth = usize::MAX;
                }
            }
            Token::Mark('[') if depth == usize::MAX => depth = 1,
            Token::Mark('[') if depth > 0 => depth += 1,
            Token::Mark(']') if depth > 0 && depth != usize::MAX => depth -= 1,
            // `path =` within an attribute (the word alone may be anything
            // else there, such as an argument of a message: `path.display()`).
            Token::Word(word)
                if word == "path"
                    && depth > 0
                    && depth != usize::MAX
                    && ahead(1) == Some(&Token::Mark('=')) =>
            {
                match ahead(2) {
                    Some(Token::Text(named)) => pulled.push(Ok(relative(named))),
                    _ => pulled.push(Err(format!("{file}: a path attribute of another form"))),
                }
            }
            Token::Word(word) if word == "include" && ahead(1) == Some(&Token::Mark('!')) => {
                let generated = [
                    Token::Mark('('),
                    Token::Word("concat".to_owned()),
                    Token::Mark('!'),
                    Token::Mark('('),
                    Token::Word("env".to_owned()),
                    Token::Mark('!'),
                    Token::Mark('('),
                    Token::Text("OUT_DIR".to_owned()),
                    Token::Mark(')'),
                    Token::Mark(','),
                    Token::Text("/junk_data.rs".to_owned()),
                    Token::Mark(')'),
                    Token::Mark(')'),
                ];
                if found.get(at + 2..at + 2 + generated.len()) == Some(&generated[..]) {
                    pulled.push(Ok(GENERATED.to_owned()));
                } else if let (
                    Some(Token::Mark('(')),
                    Some(Token::Text(named)),
                    Some(Token::Mark(')')),
                ) = (ahead(2), ahead(3), ahead(4))
                {
                    pulled.push(Ok(relative(named)));
                } else {
                    pulled.push(Err(format!("{file}: an include! of another form")));
                }
            }
            _ => {}
        }
    }
    pulled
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
/// code, or an attribute that would allow it; nor do the tables that the
/// build script generates, which `src/data.rs` includes.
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
    let generated = fs::read_to_string(GENERATED).expect("read the generated tables");
    assert!(
        words(&generated).iter().any(|word| word == "static"),
        "the generated tables are read"
    );
    for word in words(&generated) {
        if word == "unsafe" || word == "unsafe_code" {
            offenders.push(format!("{GENERATED}: `{word}`"));
        }
    }
    assert!(
        offenders.is_empty(),
        "unsafe code, or an allowance of it, outside {ALLOWED}:\n{}",
        offenders.join("\n")
    );
}

/// Code pulled in from another file (a module named by `#[path]`, a text
/// included by `include!`) is a source that the test above reads, or the
/// generated tables, which it reads too; any other form is refused, since
/// the test could not tell what it pulls in (finding TP14 of the final
/// review). The forms the package uses are seen, so the silence elsewhere
/// means something.
#[test]
fn included_code_is_read_too() {
    let read = sources();
    let mut seen = Vec::new();
    let mut offenders = Vec::new();
    for source in &read {
        let text = fs::read_to_string(root().join(source)).expect("read a source");
        for pulled in pulled_in(source, &text) {
            match pulled {
                Ok(named) if named == GENERATED || read.contains(&named) => {
                    seen.push(format!("{source} -> {named}"));
                }
                Ok(named) => offenders.push(format!("{source}: {named} is not read")),
                Err(form) => offenders.push(form),
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "code pulled in unread:\n{}",
        offenders.join("\n")
    );
    for expected in [
        "build.rs -> src/matching.rs".to_owned(),
        "build.rs -> src/schema.rs".to_owned(),
        format!("src/data.rs -> {GENERATED}"),
    ] {
        assert!(seen.contains(&expected), "{expected} not seen in {seen:?}");
    }
}

/// The reading of `#[path]` and `include!` finds what it must, resolves it
/// against the including file's folder, and refuses what it cannot read.
#[test]
fn pulled_in_code_is_found() {
    let found = pulled_in(
        "src/a/b.rs",
        "#[path = \"../c.rs\"] mod c;\n#![cfg_attr(x, path = \"d.rs\")]\n\
         include!(\"e/f.rs\");\n\
         include!(concat!(env!(\"OUT_DIR\"), \"/junk_data.rs\"));\n\
         let path = \"not an attribute\";\n\
         // #[path = \"in a comment\"]\n",
    );
    assert_eq!(
        found,
        [
            Ok("src/c.rs".to_owned()),
            Ok("src/a/d.rs".to_owned()),
            Ok("src/a/e/f.rs".to_owned()),
            Ok(GENERATED.to_owned()),
        ]
    );
    let refused = pulled_in(
        "build.rs",
        "#[path = concat!(\"x\", \".rs\")] mod x;\ninclude!(concat!(\"y\", \".rs\"));\n",
    );
    assert_eq!(
        refused,
        [
            Err("build.rs: a path attribute of another form".to_owned()),
            Err("build.rs: an include! of another form".to_owned()),
        ]
    );
    assert_eq!(slashed(Path::new("../outside.rs")), "../outside.rs");
    assert_eq!(slashed(Path::new("src/./a/../b.rs")), "src/b.rs");
    // Every kind of literal is a text, whatever it holds.
    assert_eq!(
        tokens("r#\"a\"# b\"c\" \"d\" c\"e\" r\"f\""),
        ["a", "c", "d", "e", "f"].map(|text| Token::Text(text.to_owned()))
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
