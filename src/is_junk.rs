/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * Classification of file and directory names, and of files on disk:
 * is_junk_file and the functions that explain its verdict.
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

//! Classification of names, and of files on disk.
//!
//! # How a file name is decided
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
//! A safe rule makes the name junk, an unsafe rule makes it listed but not
//! junk, and no rule leaves it unlisted. A safe *companion* pattern (the
//! `AppleDouble` `._NAME` of macOS) makes the name a
//! [`Companion`](NameVerdict::Companion): junk only when the file it
//! accompanies is gone or is junk itself, which the name alone cannot tell.
//!
//! # How a directory name is decided
//!
//! By the exact **directory-name** rules alone.
//!
//! # Files on disk
//!
//! Only a **regular file** is ever junk. Symbolic links are never followed:
//! a link is not junk, whatever its name or its target. [`classify`]
//! resolves a companion by looking beside it for the file it accompanies.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use crate::data::{self, Rule};
use crate::error::{JetsamError, Result};

/// The verdict on a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameVerdict {
    /// The name matches a rule marked safe: a regular file (or, for a
    /// directory rule, a directory) with this name is junk.
    Junk(&'static Rule),
    /// The name matches a rule marked not safe: the name is known, but what
    /// carries it is not junk.
    Unsafe(&'static Rule),
    /// The name is that of a companion file, such as the `AppleDouble` file
    /// `._NAME` that accompanies `NAME`. It is junk only when the file it
    /// accompanies is gone or is junk itself: from
    /// [`classify_name`], which sees the name alone, this means "it
    /// depends"; from [`classify`], which has looked, it means the file it
    /// accompanies is still there and is not junk.
    Companion(&'static Rule),
    /// The name matches no rule.
    Unlisted,
}

impl NameVerdict {
    /// The verdict that a rule gives on its own.
    const fn of_rule(rule: &'static Rule) -> Self {
        if !rule.safe {
            Self::Unsafe(rule)
        } else if rule.companion {
            Self::Companion(rule)
        } else {
            Self::Junk(rule)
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
            Self::Junk(rule) | Self::Unsafe(rule) | Self::Companion(rule) => Some(rule),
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
        // A link is a link before it is anything else: its target is never
        // looked at.
        if file_type.is_symlink() {
            return Self::Symlink;
        }
        // On Windows, junctions and cloud placeholders are reparse points
        // that the standard library may report as directories or files;
        // they are never entered and never junk.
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
        // The special files of Unix.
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
        // Only exotic objects (union-mount whiteouts) get here; no ordinary
        // user can create one, so no test reaches this line.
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

/// The name of the file that a companion named `name` accompanies, under
/// the companion rule `rule` (of the form `PREFIX*`): what follows the
/// prefix, unless that is empty, `.` or `..` (which name no file).
pub(crate) fn companion_target<'name>(rule: &Rule, name: &'name [u8]) -> Option<&'name [u8]> {
    // The schema guarantees the form PREFIX* for companion patterns, so the
    // prefix is the key without its final byte.
    let prefix = &rule.key.as_bytes()[..rule.key.len().saturating_sub(1)];
    let target = name.strip_prefix(prefix)?;
    (!matches!(target, b"" | b"." | b"..")).then_some(target)
}

/// Classifies a file name given as the bytes the operating system stores.
pub(crate) fn classify_bytes(name: &[u8]) -> NameVerdict {
    // 1. An exact file name is the most specific rule there is.
    if let Some(rule) = data::find_filename_bytes(name) {
        return NameVerdict::of_rule(rule);
    }
    // 2. Patterns: any unsafe match decides at once (fail closed); otherwise
    //    the first safe match in the data's order decides.
    let mut first_safe = None;
    for rule in data::patterns() {
        if !glob_matches(rule.key.as_bytes(), name) {
            continue;
        }
        // A companion pattern matches only a name that names another file
        // after its prefix: "._" alone accompanies nothing.
        if rule.companion && companion_target(rule, name).is_none() {
            continue;
        }
        if !rule.safe {
            return NameVerdict::Unsafe(rule);
        }
        first_safe.get_or_insert(rule);
    }
    if let Some(rule) = first_safe {
        return NameVerdict::of_rule(rule);
    }
    // 3. The extension, if the name has one and it is listed.
    extension(name)
        .and_then(data::find_extension_bytes)
        .map_or(NameVerdict::Unlisted, NameVerdict::of_rule)
}

/// Classifies a directory name given as the bytes the operating system
/// stores: by the exact directory-name rules alone.
pub(crate) fn classify_directory_bytes(name: &[u8]) -> NameVerdict {
    data::find_directory_bytes(name).map_or(NameVerdict::Unlisted, NameVerdict::of_rule)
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
/// [`Unsafe`](NameVerdict::Unsafe), a safe companion pattern
/// [`Companion`](NameVerdict::Companion) (junk only if the file it
/// accompanies is gone or is junk, which needs [`classify`] to tell), and
/// no rule [`Unlisted`](NameVerdict::Unlisted).
///
/// ```
/// use jetsam::{classify_name, NameVerdict};
///
/// assert!(classify_name("report.TMP").is_junk());
/// assert!(matches!(classify_name("Cargo.lock"), NameVerdict::Unsafe(_)));
/// assert!(matches!(classify_name("._photo.jpg"), NameVerdict::Companion(_)));
/// assert_eq!(classify_name("main.rs"), NameVerdict::Unlisted);
/// ```
#[must_use]
pub fn classify_name(name: impl AsRef<OsStr>) -> NameVerdict {
    classify_bytes(name.as_ref().as_encoded_bytes())
}

/// Classifies a directory name (the last component of a path) by the
/// directory-name rules alone. A junk directory is removed whole by
/// [`remove_empty_dir`](crate::remove_empty_dir); an unsafe one stops it.
///
/// ```
/// use jetsam::{classify_directory_name, NameVerdict};
///
/// assert!(classify_directory_name("@eaDir").is_junk());
/// assert!(matches!(classify_directory_name(".Trashes"), NameVerdict::Unsafe(_)));
/// assert_eq!(classify_directory_name("Photos"), NameVerdict::Unlisted);
/// ```
#[must_use]
pub fn classify_directory_name(name: impl AsRef<OsStr>) -> NameVerdict {
    classify_directory_bytes(name.as_ref().as_encoded_bytes())
}

/// Whether a file with this name would be junk, by the rules alone. A
/// companion name is not junk by name alone.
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

/// Rebuilds a name from bytes taken out of an encoded name.
///
/// On Unix the bytes are the name. Elsewhere only valid UTF-8 can be turned
/// back into a name without unsafe code; anything else yields an empty name,
/// which names no sibling, so a companion of it is kept (the safe outcome).
fn name_from_bytes(bytes: &[u8]) -> OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        OsStr::from_bytes(bytes).to_owned()
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes)
            .map(OsString::from)
            .unwrap_or_default()
    }
}

/// Resolves a companion verdict for the file at `path` by looking beside
/// it: the companion is junk if the file it accompanies is gone, or is a
/// junk regular file, or is a junk directory. Any other verdict is returned
/// as it is.
fn resolve_companion(path: &Path, verdict: NameVerdict) -> NameVerdict {
    let NameVerdict::Companion(rule) = verdict else {
        return verdict;
    };
    // classify_bytes only returns Companion for a name with a valid target,
    // so the target is always found; the default is never used but keeps
    // the outcome safe if it ever were.
    let name = path.file_name().unwrap_or_default().as_encoded_bytes();
    let own_name = name_from_bytes(companion_target(rule, name).unwrap_or_default());
    let own = path.with_file_name(&own_name);
    match fs::symlink_metadata(&own) {
        // Gone: the companion describes nothing any more.
        Err(cause)
            if matches!(
                cause.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            NameVerdict::Junk(rule)
        }
        // Present but unreadable: the companion is kept, as nothing can be
        // known about the file it describes.
        Err(_) => verdict,
        Ok(metadata) => match FileKind::of(&metadata) {
            // A regular file that is junk itself (its own companion chain
            // resolved in turn) makes its companion junk too.
            FileKind::RegularFile if classify(&own).is_ok_and(NameVerdict::is_junk) => {
                NameVerdict::Junk(rule)
            }
            FileKind::Directory if classify_directory_name(&own_name).is_junk() => {
                NameVerdict::Junk(rule)
            }
            // Anything else that is there, and is not junk, keeps its
            // companion: deleting it would lose that thing's metadata.
            _ => verdict,
        },
    }
}

/// Classifies the file at `path`, without following symbolic links, and
/// resolves a companion by looking beside it for the file it accompanies.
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
    // symlink_metadata is lstat: the link itself, never its target.
    let metadata = fs::symlink_metadata(path).map_err(|cause| lstat_error(path, cause))?;
    match FileKind::of(&metadata) {
        FileKind::RegularFile => {
            // A regular file always has a last component; the default only
            // keeps the code free of a panic path.
            let verdict = classify_name(path.file_name().unwrap_or_default());
            Ok(resolve_companion(path, verdict))
        }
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
/// [`classify_name`] for how a name is decided); a companion file is junk
/// if the file it accompanies is gone or is junk itself. A path that does
/// not exist, cannot be examined, or names anything but a regular file is
/// not junk; [`classify`] tells these cases apart.
#[must_use]
pub fn is_junk_file(path: impl AsRef<Path>) -> bool {
    classify(path).is_ok_and(NameVerdict::is_junk)
}

#[cfg(test)]
mod tests {
    //! Unit tests of extension extraction, pattern matching, companions and
    //! the order in which rules decide.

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
        assert_eq!(
            classify_name(".DS_Store").rule().map(|rule| rule.kind),
            Some(data::RuleKind::Filename)
        );
        let verdict = classify_name("~$x.tmp");
        assert!(
            matches!(verdict, NameVerdict::Unsafe(rule) if rule.key == "~$*"),
            "{verdict:?}"
        );
        assert!(matches!(classify_name("x.tmp"), NameVerdict::Junk(rule) if rule.key == "tmp"));
        assert_eq!(classify_name("x.py"), NameVerdict::Unlisted);
        assert_eq!(classify_name(""), NameVerdict::Unlisted);
    }

    /// Companion names: the `AppleDouble` pattern outranks the extension,
    /// yields to an unsafe pattern, and needs a real name after its prefix.
    #[test]
    fn companion_names() {
        let verdict = classify_name("._Cargo.lock");
        assert!(
            matches!(verdict, NameVerdict::Companion(rule) if rule.key == "._*"),
            "{verdict:?}"
        );
        assert!(!verdict.is_junk());
        assert!(matches!(
            classify_name("._notes.swp"),
            NameVerdict::Unsafe(_)
        ));
        for name in ["._", "._.", "._.."] {
            assert_eq!(classify_name(name), NameVerdict::Unlisted, "{name:?}");
        }
        let rule = verdict.rule().expect("a rule");
        assert_eq!(companion_target(rule, b"._a.b"), Some(&b"a.b"[..]));
        assert_eq!(companion_target(rule, b"x._a"), None);
    }

    /// Directory names are decided by the directory rules alone.
    #[test]
    fn directory_names() {
        assert!(classify_directory_name(".AppleDouble").is_junk());
        assert!(matches!(
            classify_directory_name(".fseventsd"),
            NameVerdict::Unsafe(_)
        ));
        assert_eq!(classify_directory_name(".DS_Store"), NameVerdict::Unlisted);
        assert_eq!(classify_name("@eaDir"), NameVerdict::Unlisted);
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
        assert!(!is_junk_name("._x"));
    }

    /// Bytes of a name come back as the same name.
    #[test]
    fn names_round_trip_through_bytes() {
        assert_eq!(name_from_bytes(b"photo.jpg"), OsString::from("photo.jpg"));
        assert_eq!(name_from_bytes(b""), OsString::new());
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
