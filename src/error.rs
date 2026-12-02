/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The error type of the crate, and the reasons an entry is not junk.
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

//! The error type of the crate, and the reasons an entry is not junk.
//!
//! Following the Rust API guidelines, the message of an error does not
//! repeat the message of its [`source`](std::error::Error::source): a
//! program that reports errors should walk the chain of sources (the
//! command-line programs of this crate do).

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::clean::CleanOutcome;
use crate::data::Rule;
use crate::is_junk::FileKind;
use crate::remove_empty::RemoveOutcome;

/// Why an entry met during a removal is not junk, and so blocks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NonJunkReason {
    /// A regular file whose name matches no rule.
    Unlisted,
    /// A regular file, or a directory, whose name matches a rule that is not
    /// safe (`Cargo.lock`, a volume's `.Trashes`).
    Unsafe(&'static Rule),
    /// Something other than a regular file or a directory, such as a
    /// symbolic link, which is never junk whatever its name (even inside a
    /// junk directory).
    NotRegular(FileKind),
    /// A directory that is not a junk directory, met by a removal that is
    /// not recursive.
    Subdirectory,
    /// A directory on another file system, which a removal never enters
    /// (junk directory or not).
    MountPoint,
    /// A companion (`._NAME`) whose file is there and is not junk: it
    /// arrived after the tree was checked, and the companion holds its
    /// metadata, so it stays.
    Accompanies(&'static Rule),
    /// The directory to remove lies inside a directory whose name a rule
    /// lists as not safe (a volume's `.Trashes`).
    InsideUnsafe(&'static Rule),
    /// A directory that carries named data streams (`folder:notes.txt` on
    /// Windows): data of the folder itself, which no listing shows, which
    /// would go with the folder, and which no rule can judge by a name. Junk
    /// folders are refused too. Only Windows reports them; the streams of a
    /// junk file go with the file, as its contents do.
    NamedStreams,
    /// The file is named in Windows' list of the files to rename or delete
    /// at its next start (`PendingFileRenameOperations`), where installers
    /// stage the files they could not replace while they were in use: it is
    /// kept whatever its name or age (the owner's decision 15 of 2nd
    /// December 2026). Only Windows has the list.
    PendingReboot,
    /// A regular file that the unsafe option would let go (its name matched
    /// only by overridable rules, or a `.tmp` old enough for the option), but
    /// the option is suspended: Windows' list of the files to rename or
    /// delete at its next start could not be read, and while it cannot, only
    /// safe junk goes (the decisions on the review of 2nd December 2026).
    /// The rule is the one that refuses the file without the option.
    UnsafeSuspended(&'static Rule),
}

impl fmt::Display for NonJunkReason {
    /// Completes the sentence "found non-junk entry 'PATH': ...", so each
    /// reason reads as a clause that says why, naming the rule where one
    /// decided.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unlisted => formatter.write_str("its name matches no junk rule"),
            // The note of an unsafe rule is the reason a person needs to see:
            // "extension "lock" lists it as lock, but not as safe to delete:
            // Lock or marker file ...". The schema requires the note for every
            // unsafe rule; the noteless arm is for rules built by hand.
            Self::Unsafe(rule) => match rule.note {
                Some(note) => write!(
                    formatter,
                    "{rule} lists it as {}, but not as safe to delete: {note}",
                    rule.category
                ),
                None => write!(
                    formatter,
                    "{rule} lists it as {}, but not as safe to delete",
                    rule.category
                ),
            },
            Self::NotRegular(kind) => {
                write!(formatter, "it is a {kind}, and only regular files are junk")
            }
            Self::Subdirectory => {
                formatter.write_str("it is a subdirectory, and the removal is not recursive")
            }
            Self::MountPoint => formatter
                .write_str("it is the mount point of another file system, which is never crossed"),
            Self::Accompanies(rule) => write!(
                formatter,
                "{rule} makes it the companion of a file that is there and is not junk, whose metadata it holds"
            ),
            Self::InsideUnsafe(rule) => match rule.note {
                Some(note) => write!(
                    formatter,
                    "it lies inside a directory listed as not safe to delete ({rule}): {note}"
                ),
                None => write!(
                    formatter,
                    "it lies inside a directory listed as not safe to delete ({rule})"
                ),
            },
            // The same words as the Python package's.
            Self::NamedStreams => formatter.write_str(
                "it carries named data streams, which are not entries and may hold data that is not junk",
            ),
            Self::PendingReboot => formatter.write_str(
                "it is named in the system's list of files to rename or delete at the next restart",
            ),
            // The same words as the Python package's.
            Self::UnsafeSuspended(rule) => write!(
                formatter,
                "{rule} lists it as {}; the unsafe option would let it go, but it is suspended: the system's list of files to rename or delete at the next restart could not be read",
                rule.category
            ),
        }
    }
}

/// An error of this crate.
///
/// Every variant names the path concerned, as the caller gave it (joined
/// with the entry's path within the tree, for entries of a tree), so that a
/// message can be acted on without further context.
///
/// The messages are written by hand rather than by `thiserror`'s attributes,
/// which derive the [`source`](std::error::Error::source) alone, so that
/// each template exists once and can write its path in two ways: as
/// [`Path::display`] does, here, and escaped, in the command-line programs.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum JetsamError {
    /// An operating-system error on `path`; the cause is the source.
    Io {
        /// The path the operation concerned.
        path: PathBuf,
        /// The error of the operating system.
        #[source]
        source: io::Error,
    },

    /// The path does not exist.
    NotFound(
        /// The path given.
        PathBuf,
    ),

    /// The path exists but is not a directory (a symbolic link to a
    /// directory is not a directory: links are never followed).
    NotADirectory {
        /// The path given.
        path: PathBuf,
        /// What the path is instead.
        kind: FileKind,
    },

    /// The path exists but is not a regular file.
    NotAFile {
        /// The path given.
        path: PathBuf,
        /// What the path is instead.
        kind: FileKind,
    },

    /// A directory tree holds an entry that is not junk, so it was not
    /// removed.
    ContainsNonJunk {
        /// The entry, as the path given joined with the entry's path within
        /// the tree.
        path: PathBuf,
        /// Why the entry is not junk.
        reason: NonJunkReason,
    },

    /// A removal began and stopped before it finished, because the tree
    /// changed or the system refused an operation that could not be
    /// predicted. Only junk was removed; the source says why it stopped.
    Incomplete {
        /// What had been removed when the removal stopped.
        removed: RemoveOutcome,
        /// Why the removal stopped.
        #[source]
        source: Box<JetsamError>,
    },

    /// A cleaning ([`clean_dir`](crate::clean_dir), or the check of one,
    /// [`check_clean`](crate::check_clean)) met failures, and carried on:
    /// it removed every other junk file it could (or, from the check, would
    /// remove them), and each failure says what failed and why. Each file
    /// was removed or left untouched; no directory was removed.
    IncompleteClean {
        /// What was removed (or, from the check, would be).
        cleaned: CleanOutcome,
        /// Every failure, in the order met, each an error of its own with
        /// the path concerned and its cause (`Io` for a file that could not
        /// be removed, a folder that could not be entered, or one that
        /// moved or was replaced while the cleaning was inside it).
        failures: Vec<JetsamError>,
    },
}

impl JetsamError {
    /// The message of the error, with the path it names written by `show`.
    ///
    /// The templates of the messages exist here alone, and serve two
    /// readers: the library's [`Display`](fmt::Display), which writes a
    /// path with [`Path::display`], as it always has, and the command-line
    /// programs, which write it with their escaping (`cli::escape_path`),
    /// so that a name holding a line feed or an escape sequence can neither
    /// forge a line of their output nor drive the terminal. Nothing else in
    /// a message comes from outside the crate: the reasons and the kinds
    /// are its own words. A message does not repeat its source: the cause
    /// of an I/O error is a message of the system (or of the crate) that
    /// names no path, and the error that stopped a removal is an error of
    /// this type, which the programs render in its turn, its path written
    /// in the same way.
    pub(crate) fn describe(&self, show: &dyn Fn(&Path) -> String) -> String {
        match self {
            Self::Io { path, .. } => format!("I/O error on '{}'", show(path)),
            Self::NotFound(path) => format!("path does not exist: '{}'", show(path)),
            Self::NotADirectory { path, kind } => {
                format!("not a directory: '{}' is a {kind}", show(path))
            }
            Self::NotAFile { path, kind } => {
                format!("not a regular file: '{}' is a {kind}", show(path))
            }
            Self::ContainsNonJunk { path, reason } => {
                format!("found non-junk entry '{}': {reason}", show(path))
            }
            Self::Incomplete { removed, .. } => {
                format!("removal stopped after removing {removed}")
            }
            Self::IncompleteClean { failures, .. } => format!(
                "cleaning met {} {}",
                failures.len(),
                if failures.len() == 1 {
                    "failure"
                } else {
                    "failures"
                }
            ),
        }
    }
}

impl fmt::Display for JetsamError {
    /// The message of the error, its path written by [`Path::display`]: a
    /// path that is not valid Unicode is shown with its invalid parts
    /// replaced by U+FFFD, and every other character as it is.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.describe(&|path| path.display().to_string()))
    }
}

/// The result type of this crate.
pub type Result<T> = std::result::Result<T, JetsamError>;

#[cfg(test)]
mod tests {
    //! Tests of the messages of errors and reasons.

    use super::*;
    use crate::data::{find_extension, find_filename};

    /// Every reason explains itself in words.
    #[test]
    fn reasons_explain_themselves() {
        assert_eq!(
            NonJunkReason::Unlisted.to_string(),
            "its name matches no junk rule"
        );
        let lock = find_extension("lock").expect("listed");
        let text = NonJunkReason::Unsafe(lock).to_string();
        assert!(
            text.starts_with("extension \"lock\" lists it as lock, but not as safe to delete: "),
            "{text}"
        );
        assert_eq!(
            NonJunkReason::NotRegular(FileKind::Symlink).to_string(),
            "it is a symbolic link, and only regular files are junk"
        );
        assert_eq!(
            NonJunkReason::Subdirectory.to_string(),
            "it is a subdirectory, and the removal is not recursive"
        );
        assert_eq!(
            NonJunkReason::MountPoint.to_string(),
            "it is the mount point of another file system, which is never crossed"
        );
        assert_eq!(
            NonJunkReason::NamedStreams.to_string(),
            "it carries named data streams, which are not entries and may hold data that is not junk"
        );
        assert_eq!(
            NonJunkReason::PendingReboot.to_string(),
            "it is named in the system's list of files to rename or delete at the next restart"
        );
        let bak = find_extension("bak").expect("listed");
        assert_eq!(
            NonJunkReason::UnsafeSuspended(bak).to_string(),
            "extension \"bak\" lists it as backup; the unsafe option would let it go, but it is suspended: the system's list of files to rename or delete at the next restart could not be read"
        );
    }

    /// An unsafe rule without a note (which the schema forbids, but the
    /// type allows) is explained without one.
    #[test]
    fn unsafe_reason_without_note() {
        let mut rule = *find_filename(".DS_Store").expect("listed");
        rule.safe = false;
        rule.note = None;
        let leaked: &'static Rule = Box::leak(Box::new(rule));
        assert_eq!(
            NonJunkReason::Unsafe(leaked).to_string(),
            "file name \".DS_Store\" lists it as os-metadata, but not as safe to delete"
        );
        assert_eq!(
            NonJunkReason::InsideUnsafe(leaked).to_string(),
            "it lies inside a directory listed as not safe to delete (file name \".DS_Store\")"
        );
    }

    /// Errors name their path and, for I/O errors, keep the cause as the
    /// source rather than repeating it.
    #[test]
    fn errors_name_their_paths() {
        let failure = JetsamError::Io {
            path: PathBuf::from("a/b"),
            source: io::Error::from(io::ErrorKind::PermissionDenied),
        };
        assert_eq!(failure.to_string(), "I/O error on 'a/b'");
        assert!(std::error::Error::source(&failure).is_some());
        assert_eq!(
            JetsamError::NotFound(PathBuf::from("x")).to_string(),
            "path does not exist: 'x'"
        );
        assert_eq!(
            JetsamError::NotADirectory {
                path: PathBuf::from("l"),
                kind: FileKind::Symlink
            }
            .to_string(),
            "not a directory: 'l' is a symbolic link"
        );
        assert_eq!(
            JetsamError::NotAFile {
                path: PathBuf::from("d"),
                kind: FileKind::Directory
            }
            .to_string(),
            "not a regular file: 'd' is a directory"
        );
        assert_eq!(
            JetsamError::ContainsNonJunk {
                path: PathBuf::from("d/x.py"),
                reason: NonJunkReason::Unlisted
            }
            .to_string(),
            "found non-junk entry 'd/x.py': its name matches no junk rule"
        );
        let stopped = JetsamError::Incomplete {
            removed: RemoveOutcome {
                directories_removed: 1,
                files_removed: 2,
            },
            source: Box::new(JetsamError::NotFound(PathBuf::from("x"))),
        };
        assert_eq!(
            stopped.to_string(),
            "removal stopped after removing 1 directory, 2 files"
        );
        let source = std::error::Error::source(&stopped).expect("a source");
        assert_eq!(source.to_string(), "path does not exist: 'x'");
        for (count, words) in [
            (1, "cleaning met 1 failure"),
            (2, "cleaning met 2 failures"),
        ] {
            let failures = (0..count)
                .map(|_| JetsamError::NotFound(PathBuf::from("x")))
                .collect();
            let incomplete = JetsamError::IncompleteClean {
                cleaned: CleanOutcome::default(),
                failures,
            };
            assert_eq!(incomplete.to_string(), words);
            assert!(std::error::Error::source(&incomplete).is_none());
        }
    }

    /// Every path of a message is written by the function given, and by
    /// nothing else; with `Path::display` the message is the error's own
    /// `Display`, byte for byte.
    #[test]
    fn messages_write_their_paths_as_asked() {
        // A writer of paths that no message could produce by itself.
        let marked = |path: &Path| format!("<{}>", path.display());
        let display = |path: &Path| path.display().to_string();
        let errors = [
            JetsamError::Io {
                path: PathBuf::from("a/b"),
                source: io::Error::from(io::ErrorKind::PermissionDenied),
            },
            JetsamError::NotFound(PathBuf::from("x")),
            JetsamError::NotADirectory {
                path: PathBuf::from("l"),
                kind: FileKind::Symlink,
            },
            JetsamError::NotAFile {
                path: PathBuf::from("d"),
                kind: FileKind::Directory,
            },
            JetsamError::ContainsNonJunk {
                path: PathBuf::from("d/x.py"),
                reason: NonJunkReason::Unlisted,
            },
        ];
        let expected = [
            "I/O error on '<a/b>'",
            "path does not exist: '<x>'",
            "not a directory: '<l>' is a symbolic link",
            "not a regular file: '<d>' is a directory",
            "found non-junk entry '<d/x.py>': its name matches no junk rule",
        ];
        for (error, words) in errors.iter().zip(expected) {
            assert_eq!(error.describe(&marked), words);
            assert_eq!(error.describe(&display), error.to_string());
        }
        // The messages that name no path are the same whatever writes one.
        let stopped = JetsamError::Incomplete {
            removed: RemoveOutcome::default(),
            source: Box::new(JetsamError::NotFound(PathBuf::from("x"))),
        };
        let incomplete = JetsamError::IncompleteClean {
            cleaned: CleanOutcome::default(),
            failures: Vec::new(),
        };
        for error in [stopped, incomplete] {
            assert_eq!(error.describe(&marked), error.to_string());
        }
    }
}
