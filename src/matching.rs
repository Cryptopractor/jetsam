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
//!
//! One pattern matcher serves both kinds of pattern: those for the names of
//! regular files match exactly ([`glob_matches`]), and those for the names
//! of folders, which are all listed as not safe, without regard to ASCII
//! case ([`glob_matches_ignoring_ascii_case`]), so that no spelling of an
//! unsafe folder escapes them.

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
/// bytes, including none, and every other byte stands for itself exactly.
///
/// This is how the patterns for the names of regular files match: a file
/// name is compared exactly, as its exact rules are (see
/// [`glob_matches_with`] for the algorithm).
pub(crate) fn glob_matches(glob: &[u8], name: &[u8]) -> bool {
    glob_matches_with(glob, name, |left, right| left == right)
}

/// Whether `name` matches `glob` without regard to ASCII case: each `*`
/// stands for any run of bytes, including none, and every other byte stands
/// for itself in either ASCII case (`A` to `Z` and `a` to `z` only, so that
/// no other byte, and no part of a character outside ASCII, ever matches
/// another).
///
/// This is how the patterns for the names of folders match. They are all
/// listed as not safe, and a folder listed as not safe must be refused
/// under every spelling that a case-insensitive volume would open as it
/// (`.trash-1001` for `.Trash-1001`): when the case of a name leaves any
/// doubt, a removal refuses rather than removes. Matching under ASCII case
/// folding is exactly matching the two names folded to lower case, which is
/// how the Python package's twin of this function decides; the comparison
/// is made byte by byte here, so that nothing is copied or allocated.
pub(crate) fn glob_matches_ignoring_ascii_case(glob: &[u8], name: &[u8]) -> bool {
    glob_matches_with(glob, name, |left, right| left.eq_ignore_ascii_case(&right))
}

/// Whether `name` matches `glob`, two bytes being the same where `same`
/// says so (which must be an equivalence: reflexive, symmetric and
/// transitive, as equality and ASCII case folding both are).
///
/// The pattern is split at its first and last `*` into a prefix, a middle
/// and a suffix: the name must start with the prefix and end with the
/// suffix (without the two overlapping), and the `*`-separated pieces of
/// the middle must occur in order in what lies between; finding each piece
/// at its leftmost position is optimal, so the match never backtracks.
/// The argument holds for any equivalence of bytes, since it only ever asks
/// whether a piece occurs at a place, never what the bytes are.
fn glob_matches_with(glob: &[u8], name: &[u8], same: impl Fn(u8, u8) -> bool + Copy) -> bool {
    // Two runs of bytes are the same if they are as long as each other and
    // the same byte for byte.
    let alike = |left: &[u8], right: &[u8]| {
        left.len() == right.len() && left.iter().zip(right).all(|(&l, &r)| same(l, r))
    };
    let Some(first_star) = glob.iter().position(|&byte| byte == b'*') else {
        // The schema requires a '*' in every pattern, but a pattern without
        // one simply means the exact name.
        return alike(glob, name);
    };
    let last_star = glob
        .iter()
        .rposition(|&byte| byte == b'*')
        .unwrap_or(first_star);
    let prefix = &glob[..first_star];
    let suffix = &glob[last_star + 1..];
    // The prefix and the suffix must both fit without sharing bytes: "ab*ba"
    // does not match "aba". Once the length is known to suffice, both ends
    // of the name can be cut without fear of running past it.
    if name.len() < prefix.len() + suffix.len()
        || !alike(&name[..prefix.len()], prefix)
        || !alike(&name[name.len() - suffix.len()..], suffix)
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
        match rest
            .windows(piece.len())
            .position(|window| alike(window, piece))
        {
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
            // Every match that holds exactly holds without regard to case,
            // and so does every refusal that no letter could change.
            assert_eq!(
                glob_matches_ignoring_ascii_case(glob.as_bytes(), name.as_bytes()),
                expected,
                "{glob:?} against {name:?}, ignoring case"
            );
        }
    }

    /// Patterns for folder names match without regard to ASCII case, in
    /// the prefix, the suffix and the pieces between stars alike, and in
    /// nothing else: a byte outside ASCII matches only itself, so a
    /// look-alike of a letter (the Kelvin sign for `K`, the long s for `s`)
    /// never matches. The exact matcher keeps telling the cases apart.
    #[test]
    fn globs_match_without_regard_to_ascii_case() {
        let cases: [(&str, &str, bool, bool); 14] = [
            // (pattern, name, exact match, match ignoring ASCII case)
            (".Trash-*", ".Trash-1001", true, true),
            (".Trash-*", ".trash-1234", false, true),
            (".Trash-*", ".TRASH-0", false, true),
            (".Trash-*", ".Trash-", true, true),
            (".Trash-*", ".Trashes", false, false),
            (".Trash-*", ".Trash", false, false),
            (".Trash-*", ".Tra\u{17f}h-1000", false, false),
            ("*.Bin", "$RECYCLE.BIN", false, true),
            ("*.Bin", "$RECYCLE.BIX", false, false),
            ("a*Mid*z", "AxmIdyZ", false, true),
            ("a*Mid*z", "AxmIyZ", false, false),
            ("Exact", "eXACT", false, true),
            ("Exact", "exacts", false, false),
            ("\u{212a}*", "k", false, false),
        ];
        for (glob, name, exact, folded) in cases {
            assert_eq!(
                glob_matches(glob.as_bytes(), name.as_bytes()),
                exact,
                "{glob:?} against {name:?}"
            );
            assert_eq!(
                glob_matches_ignoring_ascii_case(glob.as_bytes(), name.as_bytes()),
                folded,
                "{glob:?} against {name:?}, ignoring case"
            );
        }
    }
}
