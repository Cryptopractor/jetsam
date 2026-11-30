/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * Classification of file names, and of files on disk: is_junk_file and the
 * functions that explain its verdict.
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

//! Classification of file names, and of files on disk.
//!
//! # How a name is decided
//!
//! A name is compared, as the bytes the operating system stores (so a name
//! that is not valid UTF-8 is still classified), with the rules of
//! [`data`], most specific first:
//!
//! 1. an exact **file-name** rule;
//! 2. the **pattern** rules: if any matching pattern is not safe, it
//!    decides; otherwise the first matching pattern in the data decides;
//! 3. the **extension** rule for the text after the last dot, compared
//!    case-insensitively for ASCII letters. A name has no extension when it
//!    has no dot, when its only dot is its first character (`.profile`), or
//!    when it ends with a dot (`name.`).
//!
//! The rule found decides: a safe rule makes the name junk, an unsafe rule
//! makes it listed but not junk, and no rule leaves it unlisted.
//!
//! # Files on disk
//!
//! Only a **regular file** is ever junk. Symbolic links are never followed:
//! a link is not junk, whatever its name or its target.

use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use crate::data::{self, Rule};
use crate::error::{JetsamError, Result};

/// The verdict on a file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameVerdict {
    /// The name matches a rule marked safe: a regular file with this name
    /// is junk.
    Junk(&'static Rule),
    /// The name matches a rule marked not safe: the name is known, but a
    /// file with it is not junk.
    Unsafe(&'static Rule),
    /// The name matches no rule.
    Unlisted,
}

impl NameVerdict {
    /// The verdict that a rule gives.
    const fn of_rule(rule: &'static Rule) -> Self {
        if rule.safe {
            Self::Junk(rule)
        } else {
            Self::Unsafe(rule)
        }
    }

    /// Whether the verdict is junk.
    #[must_use]
    pub const fn is_junk(self) -> bool {
        matches!(self, Self::Junk(_))
    }

    /// The rule that decided the verdict, if any rule matched.
    #[must_use]
    pub const fn rule(self) -> Option<&'static Rule> {
        match self {
            Self::Junk(rule) | Self::Unsafe(rule) => Some(rule),
            Self::Unlisted => None,
        }
    }
}

/// What kind of file system object a path names, read without following
/// symbolic links.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FileKind {
    /// A regular file.
    RegularFile,
    /// A directory.
    Directory,
    /// A symbolic link.
    Symlink,
    /// A named pipe (FIFO).
    Fifo,
    /// A Unix-domain socket.
    Socket,
    /// A character device.
    CharDevice,
    /// A block device.
    BlockDevice,
    /// A Windows reparse point that is not a symbolic link, such as a
    /// junction or a cloud-storage placeholder.
    ReparsePoint,
    /// Anything else, such as a whiteout on a union mount.
    Other,
}

impl FileKind {
    /// The kind of the object that `metadata` (from
    /// [`fs::symlink_metadata`]) describes.
    #[must_use]
    pub fn of(metadata: &fs::Metadata) -> Self {
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            return Self::Symlink;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            /// The Windows attribute of a reparse point.
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Self::ReparsePoint;
            }
        }
        if file_type.is_dir() {
            return Self::Directory;
        }
        if file_type.is_file() {
            return Self::RegularFile;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if file_type.is_fifo() {
                return Self::Fifo;
            }
            if file_type.is_socket() {
                return Self::Socket;
            }
            if file_type.is_char_device() {
                return Self::CharDevice;
            }
            if file_type.is_block_device() {
                return Self::BlockDevice;
            }
        }
        Self::Other
    }

    /// The name of the kind in words, such as `"symbolic link"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegularFile => "regular file",
            Self::Directory => "directory",
            Self::Symlink => "symbolic link",
            Self::Fifo => "named pipe",
            Self::Socket => "socket",
            Self::CharDevice => "character device",
            Self::BlockDevice => "block device",
            Self::ReparsePoint => "reparse point",
            Self::Other => "special file",
        }
    }
}

impl fmt::Display for FileKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The extension of a name: the bytes after its last dot, unless the name
/// has no dot, its only dot is its first byte, or it ends with a dot.
pub(crate) fn extension(name: &[u8]) -> Option<&[u8]> {
    let dot = name.iter().rposition(|&byte| byte == b'.')?;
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

/// Classifies a name given as the bytes the operating system stores.
pub(crate) fn classify_bytes(name: &[u8]) -> NameVerdict {
    if let Some(rule) = data::find_filename_bytes(name) {
        return NameVerdict::of_rule(rule);
    }
    let mut first_safe = None;
    for rule in data::patterns() {
        if glob_matches(rule.key.as_bytes(), name) {
            if !rule.safe {
                return NameVerdict::Unsafe(rule);
            }
            first_safe.get_or_insert(rule);
        }
    }
    if let Some(rule) = first_safe {
        return NameVerdict::Junk(rule);
    }
    extension(name)
        .and_then(data::find_extension_bytes)
        .map_or(NameVerdict::Unlisted, NameVerdict::of_rule)
}

/// Classifies a file name (the last component of a path, not a path) by
/// the rules alone, without looking at the file system.
///
/// The name is compared, as the bytes the operating system stores (so a
/// name that is not valid UTF-8 is still classified), with the rules of
/// [`data`], most specific first:
///
/// 1. an exact **file-name** rule;
/// 2. the **pattern** rules: if any matching pattern is not safe, it
///    decides; otherwise the first matching pattern in the data decides;
/// 3. the **extension** rule for the text after the last dot, compared
///    case-insensitively for ASCII letters only. A name has no extension
///    when it has no dot, when its only dot is its first character
///    (`.profile`), or when it ends with a dot (`name.`).
///
/// A safe rule makes the name [`Junk`](NameVerdict::Junk), an unsafe rule
/// [`Unsafe`](NameVerdict::Unsafe), and no rule
/// [`Unlisted`](NameVerdict::Unlisted).
///
/// ```
/// use jetsam::{classify_name, NameVerdict};
///
/// assert!(classify_name("report.TMP").is_junk());
/// assert!(matches!(classify_name("Cargo.lock"), NameVerdict::Unsafe(_)));
/// assert_eq!(classify_name("main.rs"), NameVerdict::Unlisted);
/// ```
#[must_use]
pub fn classify_name(name: impl AsRef<OsStr>) -> NameVerdict {
    classify_bytes(name.as_ref().as_encoded_bytes())
}

/// Whether a file with this name would be junk, by the rules alone.
#[must_use]
pub fn is_junk_name(name: impl AsRef<OsStr>) -> bool {
    classify_name(name).is_junk()
}

/// Turns an error of [`fs::symlink_metadata`] on `path` into the error of
/// this crate: a path that does not exist, or that runs through something
/// that is not a directory, does not exist.
pub(crate) fn lstat_error(path: &Path, cause: io::Error) -> JetsamError {
    match cause.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => {
            JetsamError::NotFound(path.to_path_buf())
        }
        _ => JetsamError::Io {
            path: path.to_path_buf(),
            source: cause,
        },
    }
}

/// Classifies the file at `path`, without following symbolic links.
///
/// # Errors
///
/// - [`JetsamError::NotFound`] if nothing exists at `path`;
/// - [`JetsamError::NotAFile`] if `path` names something other than a
///   regular file, such as a directory or a symbolic link;
/// - [`JetsamError::Io`] if the file system cannot be asked, for example for
///   lack of permission.
pub fn classify(path: impl AsRef<Path>) -> Result<NameVerdict> {
    let path = path.as_ref();
    let metadata = fs::symlink_metadata(path).map_err(|cause| lstat_error(path, cause))?;
    match FileKind::of(&metadata) {
        FileKind::RegularFile => Ok(classify_name(path.file_name().unwrap_or_default())),
        kind => Err(JetsamError::NotAFile {
            path: path.to_path_buf(),
            kind,
        }),
    }
}

/// Returns `true` if the file at `path` is a junk file that can be safely
/// deleted.
///
/// A file is junk if it is a regular file (not a symbolic link, directory
/// or special file) and its name is junk by the rules of [`data`] (see
/// [`classify_name`] for how a name is decided). A path that does not
/// exist, cannot be examined, or names anything but a regular file is not
/// junk; [`classify`] tells these cases apart.
#[must_use]
pub fn is_junk_file(path: impl AsRef<Path>) -> bool {
    classify(path).is_ok_and(NameVerdict::is_junk)
}

#[cfg(test)]
mod tests {
    //! Unit tests of extension extraction, pattern matching and the order
    //! in which rules decide.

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

    /// An exact name outranks patterns and extensions; a matching unsafe
    /// pattern outranks safe ones; extensions decide last.
    #[test]
    fn the_most_specific_rule_decides() {
        // ".DS_Store" is an exact name.
        assert_eq!(
            classify_name(".DS_Store").rule().map(|rule| rule.kind),
            Some(data::RuleKind::Filename)
        );
        // "~$x.tmp" matches the unsafe Office owner pattern, which outranks
        // the safe extension "tmp".
        let verdict = classify_name("~$x.tmp");
        assert!(
            matches!(verdict, NameVerdict::Unsafe(rule) if rule.key == "~$*"),
            "{verdict:?}"
        );
        // A plain temporary file is decided by its extension.
        assert!(matches!(classify_name("x.tmp"), NameVerdict::Junk(rule) if rule.key == "tmp"));
        assert_eq!(classify_name("x.py"), NameVerdict::Unlisted);
        assert_eq!(classify_name(""), NameVerdict::Unlisted);
    }

    /// Verdicts report their rule and whether they are junk.
    #[test]
    fn verdicts_report_their_rule() {
        let junk = classify_name("a.tmp");
        assert!(junk.is_junk());
        assert_eq!(junk.rule().map(|rule| rule.key), Some("tmp"));
        let not_junk = classify_name("Cargo.lock");
        assert!(!not_junk.is_junk());
        assert_eq!(not_junk.rule().map(|rule| rule.key), Some("lock"));
        assert!(!NameVerdict::Unlisted.is_junk());
        assert_eq!(NameVerdict::Unlisted.rule(), None);
        assert!(is_junk_name("x.TMP"));
        assert!(!is_junk_name("x.lock"));
    }

    /// Every kind names itself in words.
    #[test]
    fn kinds_have_names() {
        let names: Vec<_> = [
            FileKind::RegularFile,
            FileKind::Directory,
            FileKind::Symlink,
            FileKind::Fifo,
            FileKind::Socket,
            FileKind::CharDevice,
            FileKind::BlockDevice,
            FileKind::ReparsePoint,
            FileKind::Other,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            names,
            [
                "regular file",
                "directory",
                "symbolic link",
                "named pipe",
                "socket",
                "character device",
                "block device",
                "reparse point",
                "special file"
            ]
        );
    }

    /// Errors from reading metadata map to "not found" or to I/O errors.
    #[test]
    fn metadata_errors_are_mapped() {
        let path = Path::new("p");
        assert!(matches!(
            lstat_error(path, io::Error::from(io::ErrorKind::NotFound)),
            JetsamError::NotFound(_)
        ));
        assert!(matches!(
            lstat_error(path, io::Error::from(io::ErrorKind::NotADirectory)),
            JetsamError::NotFound(_)
        ));
        assert!(matches!(
            lstat_error(path, io::Error::from(io::ErrorKind::PermissionDenied)),
            JetsamError::Io { .. }
        ));
    }
}
