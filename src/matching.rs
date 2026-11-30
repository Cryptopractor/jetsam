/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The matching of names: the extension of a name, and the patterns of the
 * data. Shared by the library and the build script, so that the rules the
 * build validates are matched exactly as the library matches them.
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

//! The matching of names against the rules of the data.
//!
//! This module is compiled twice: into the library, which classifies names
//! with it, and into the build script (through `#[path]`), whose schema
//! checks use it to find rules that would contradict each other. One copy of
//! the code serves both, so the check and the classification cannot drift
//! apart.

/// The extension of a name: the bytes after its last dot, unless the name
/// has no dot, its only dot is its first byte, or it ends with a dot.
pub(crate) fn extension(name: &[u8]) -> Option<&[u8]> {
    let dot = name.iter().rposition(|&byte| byte == b'.')?;
    // A dot at the start makes a hidden name, not an extension (".profile");
    // a dot at the end leaves an empty extension, which nothing lists.
    if dot == 0 || dot + 1 == name.len() {
        None
    } else {
        Some(&name[dot + 1..])
    }
}

/// Whether `name` matches `glob`, in which each `*` stands for any run of
/// bytes, including none, and every other byte stands for itself.
///
/// The pattern is split at its first and last `*` into a prefix, a middle
/// and a suffix: the name must start with the prefix and end with the
/// suffix (without the two overlapping), and the `*`-separated pieces of
/// the middle must occur in order in what lies between; finding each piece
/// at its leftmost position is optimal, so the match never backtracks.
pub(crate) fn glob_matches(glob: &[u8], name: &[u8]) -> bool {
    let Some(first_star) = glob.iter().position(|&byte| byte == b'*') else {
        // The schema requires a '*' in every pattern, but a pattern without
        // one simply means the exact name.
        return glob == name;
    };
    let last_star = glob
        .iter()
        .rposition(|&byte| byte == b'*')
        .unwrap_or(first_star);
    let prefix = &glob[..first_star];
    let suffix = &glob[last_star + 1..];
    // The prefix and the suffix must both fit without sharing bytes: "ab*ba"
    // does not match "aba".
    if name.len() < prefix.len() + suffix.len()
        || !name.starts_with(prefix)
        || !name.ends_with(suffix)
    {
        return false;
    }
    let middle = if last_star > first_star {
        &glob[first_star + 1..last_star]
    } else {
        &[][..]
    };
    // Each literal piece between stars is found at its leftmost position in
    // what remains; leaving as much room as possible for the next piece is
    // what makes the greedy search correct.
    let mut rest = &name[prefix.len()..name.len() - suffix.len()];
    for piece in middle
        .split(|&byte| byte == b'*')
        .filter(|piece| !piece.is_empty())
    {
        match rest.windows(piece.len()).position(|window| window == piece) {
            Some(start) => rest = &rest[start + piece.len()..],
            None => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    //! Unit tests of extension extraction and pattern matching.

    use super::*;

    /// The extension is what follows the last dot, with the three
    /// exceptions the documentation names.
    #[test]
    fn extensions_follow_the_last_dot() {
        let cases: [(&[u8], Option<&[u8]>); 10] = [
            (b"a.tmp", Some(b"tmp")),
            (b"a.b.TMP", Some(b"TMP")),
            (b"..tmp", Some(b"tmp")),
            (b".a.swp", Some(b"swp")),
            (b".tmp", None),
            (b"tmp", None),
            (b"a.", None),
            (b".", None),
            (b"", None),
            (b"\xff\xfe.tmp", Some(b"tmp")),
        ];
        for (name, expected) in cases {
            assert_eq!(
                extension(name),
                expected,
                "{:?}",
                String::from_utf8_lossy(name)
            );
        }
    }

    /// Pattern matching with prefixes, suffixes, several stars and the
    /// boundary cases of overlap and emptiness.
    #[test]
    fn globs_match_whole_names() {
        let cases: [(&str, &str, bool); 22] = [
            ("~$*", "~$Report.docx", true),
            ("~$*", "~$", true),
            ("~$*", "x~$a", false),
            ("*.swp", ".a.swp", true),
            ("*.swp", ".swp", true),
            ("*.swp", "a.swpx", false),
            (".*.swp", ".a.swp", true),
            (".*.swp", ".swp", false),
            (".*.swp", "..swp", true),
            ("a*b*c", "abc", true),
            ("a*b*c", "aXbYc", true),
            ("a*b*c", "aXcYb", false),
            ("a*b*c", "ab", false),
            ("ab*ba", "aba", false),
            ("ab*ba", "abba", true),
            ("a**b", "ab", true),
            ("*x*", "x", true),
            ("*x*", "y", false),
            ("a*bb*c", "abbbc", true),
            ("a*bb*c", "abc", false),
            ("exact", "exact", true),
            ("exact", "exactly", false),
        ];
        for (glob, name, expected) in cases {
            assert_eq!(
                glob_matches(glob.as_bytes(), name.as_bytes()),
                expected,
                "{glob:?} against {name:?}"
            );
        }
    }
}
