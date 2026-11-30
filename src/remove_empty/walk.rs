/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The removal algorithm: resolution of the target, validation of the whole
 * tree, and the removal that re-validates every entry as it goes.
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

//! The removal algorithm, written once for every [`Backend`].
//!
//! # Phases
//!
//! 1. **Check.** The whole tree is walked and nothing is changed. Every
//!    entry must be junk:
//!    - a regular file whose name is junk, or a companion (`._NAME`), which
//!      is junk during a removal whatever happens to `NAME` (see below);
//!    - a directory whose name is a junk directory (`.AppleDouble`,
//!      `@eaDir`), which is entered and removed whole, whatever it holds;
//!    - with `recursive`, any other directory, which is entered and judged
//!      entry by entry; without it, such a directory is refused;
//!
//!    and anything else is refused: a file that is not junk, a directory
//!    whose name is listed as unsafe (`.Trashes`), a symbolic link, a
//!    special file, a mount point. The refusals that can be predicted are
//!    predicted here too: directories this process may not modify, flags
//!    and sticky directories. If anything is refused, the error names the
//!    first offending entry and nothing has been removed.
//! 2. **Remove.** The tree is walked again, and every entry is checked
//!    again at the moment it is removed: only junk is unlinked, and
//!    directories are removed with `rmdir`, which refuses a directory that
//!    is not empty. If an entry appeared after it was listed, the directory
//!    is listed again (a bounded number of times) and the newcomers are
//!    dealt with like any other entry, so junk that a file manager writes
//!    meanwhile does not stop the removal, while anything that is not junk
//!    does.
//!
//! The invariant is that **nothing that is not junk is ever removed**.
//! What cannot be promised on a live file system is that the removal is
//! all or nothing: if the tree changes, or the system refuses an operation
//! that could not be predicted, during phase 2, some junk may already be
//! gone. That is reported as [`JetsamError::Incomplete`], with the count of
//! what was removed.
//!
//! # Companions during a removal
//!
//! A companion `._NAME` in a directory being removed is always junk: either
//! `NAME` is gone, or `NAME` is in the same directory, where it must itself
//! pass the check or the whole removal is refused. Either way the companion
//! describes nothing that will survive the removal.
//!
//! # Junk directories
//!
//! A junk directory is removed whole only when it is met *inside* the tree.
//! Named as the target itself, it is judged entry by entry like any other
//! directory: `.AppleDouble` holds the metadata of the files beside it,
//! which may still exist. A directory listed as unsafe is refused even as
//! the target.
//!
//! # Order
//!
//! Entries are taken in the bytewise order of their names, depth first, so
//! the first offending entry reported is the same every time, and the same
//! as the Python package reports.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use super::RemoveOutcome;
use super::backend::{Backend, Meta, removal_blocker};
use crate::error::{JetsamError, NonJunkReason, Result};
use crate::is_junk::{
    FileKind, NameVerdict, classify_bytes, classify_directory_bytes, lstat_error,
};

/// How many times a directory that turns out not to be empty when it is
/// removed is listed again before the removal gives up.
pub(crate) const MAX_RELISTS: u8 = 3;

/// The directory to remove, as its parent and its name within the parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    /// The parent directory, which is opened following symbolic links.
    pub(crate) parent: PathBuf,
    /// The name of the directory within its parent, never followed.
    pub(crate) name: OsString,
}

/// Splits a path whose last component is a normal name into its parent
/// and that name. A path ending in `..`, `.` or a root has no such name.
fn split(path: &Path) -> Option<Target> {
    // Path::components already drops repeated separators, a trailing
    // separator and every "." that is not the first component.
    let mut components = path.components();
    match components.next_back()? {
        Component::Normal(name) => {
            let parent = components.as_path();
            Some(Target {
                // A bare name ("leftovers") lives in the current directory.
                parent: if parent.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    parent.to_path_buf()
                },
                name: name.to_owned(),
            })
        }
        _ => None,
    }
}

/// Resolves the path given into the directory to remove.
///
/// The last component is not followed if it is a symbolic link (a link is
/// not a directory). A path that ends in `.`, `..` or a root is first made
/// canonical, because those components name a directory only through
/// another one; the root of a file system is refused.
pub(crate) fn resolve(path: &Path) -> Result<Target> {
    if path.as_os_str().is_empty() {
        return Err(JetsamError::NotFound(path.to_path_buf()));
    }
    if let Some(target) = split(path) {
        return Ok(target);
    }
    // "x/..", "." and the like: ask the system what they name.
    let canonical = fs::canonicalize(path).map_err(|cause| lstat_error(path, cause))?;
    split(&canonical).ok_or_else(|| JetsamError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::InvalidInput,
            "the root of a file system cannot be removed",
        ),
    })
}

/// Whether an error from `rmdir` means that the directory was not empty
/// (some systems report `EEXIST` rather than `ENOTEMPTY`).
fn is_not_empty(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::AlreadyExists
    )
}

/// Whether two devices are known and differ.
fn different_devices(first: Option<u64>, second: Option<u64>) -> bool {
    matches!((first, second), (Some(first), Some(second)) if first != second)
}

/// The error for an entry whose removal the check predicts will be refused.
fn blocked(path: PathBuf, reason: &str) -> JetsamError {
    JetsamError::Io {
        path,
        source: io::Error::new(io::ErrorKind::PermissionDenied, reason.to_owned()),
    }
}

/// One directory being walked.
struct Frame<D> {
    /// The open directory.
    dir: D,
    /// Its metadata.
    meta: Meta,
    /// Its name within its parent.
    name: OsString,
    /// Its path within the tree (empty for the root of the tree).
    relative: PathBuf,
    /// Its entries, sorted bytewise.
    entries: Vec<OsString>,
    /// The index of the next entry to deal with.
    next: usize,
    /// How many times it has been listed again after a refused `rmdir`.
    relists: u8,
    /// Whether it is (or lies inside) a junk directory, whose regular files
    /// and directories are junk whatever their names.
    junk: bool,
}

/// Which phase a walk performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Check everything; change nothing.
    Check,
    /// Remove, checking each entry again as it goes.
    Remove,
}

/// One run of the algorithm on one tree.
struct Walk<'a, B: Backend> {
    /// The file-system operations.
    backend: &'a B,
    /// The path as given, from which the paths in errors are built.
    display: &'a Path,
    /// Whether directories that are not junk directories are entered.
    recursive: bool,
    /// The effective user of the process, for the sticky rule.
    euid: Option<u32>,
}

impl<B: Backend> Walk<'_, B> {
    /// The path to show for an entry of the tree.
    fn shown(&self, relative: &Path) -> PathBuf {
        // Joining an empty path would add a trailing separator.
        if relative.as_os_str().is_empty() {
            self.display.to_path_buf()
        } else {
            self.display.join(relative)
        }
    }

    /// Lists a directory, sorting its names bytewise.
    fn list_sorted(&self, dir: &B::Dir) -> io::Result<Vec<OsString>> {
        let mut names = self.backend.list(dir)?;
        names.sort_unstable_by(|left, right| left.as_encoded_bytes().cmp(right.as_encoded_bytes()));
        Ok(names)
    }

    /// Wraps an error met during the removal phase once something has been
    /// removed, so that the caller learns what is already gone.
    fn interrupted(phase: Phase, error: JetsamError, removed: RemoveOutcome) -> JetsamError {
        if phase == Phase::Remove && removed.total() > 0 {
            JetsamError::Incomplete {
                removed,
                source: Box::new(error),
            }
        } else {
            error
        }
    }

    /// Deals with the entry `name` of `frame`: counts or removes junk,
    /// refuses anything that is not junk, and returns the frame of a
    /// subdirectory to enter. An entry that has vanished is skipped.
    fn visit(
        &self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
        phase: Phase,
        outcome: &mut RemoveOutcome,
    ) -> Result<Option<Frame<B::Dir>>> {
        let relative = frame.relative.join(name);
        let meta = match self.backend.stat_at(&frame.dir, name) {
            Ok(meta) => meta,
            // Gone since it was listed: nothing to do.
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(cause) => {
                return Err(JetsamError::Io {
                    path: self.shown(&relative),
                    source: cause,
                });
            }
        };
        match meta.kind {
            FileKind::RegularFile => {
                self.visit_file(frame, name, &meta, &relative, phase, outcome)?;
                Ok(None)
            }
            FileKind::Directory => self.visit_directory(frame, name, meta, relative, phase),
            // Links, pipes, sockets, devices: never junk, even inside a junk
            // directory, where they have no business being.
            kind => Err(JetsamError::ContainsNonJunk {
                path: self.shown(&relative),
                reason: NonJunkReason::NotRegular(kind),
            }),
        }
    }

    /// Deals with a regular file: counts it (check) or unlinks it (remove)
    /// if it is junk, and refuses it otherwise.
    fn visit_file(
        &self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
        meta: &Meta,
        relative: &Path,
        phase: Phase,
        outcome: &mut RemoveOutcome,
    ) -> Result<()> {
        // Inside a junk directory every file is junk; elsewhere the name
        // decides, and a companion counts as junk (see the module docs).
        if !frame.junk {
            let reason = match classify_bytes(name.as_encoded_bytes()) {
                NameVerdict::Junk(_) | NameVerdict::Companion(_) => None,
                NameVerdict::Unsafe(rule) => Some(NonJunkReason::Unsafe(rule)),
                NameVerdict::Unlisted => Some(NonJunkReason::Unlisted),
            };
            if let Some(reason) = reason {
                return Err(JetsamError::ContainsNonJunk {
                    path: self.shown(relative),
                    reason,
                });
            }
        }
        if phase == Phase::Check {
            // Predict the refusals that flags and sticky directories cause.
            if let Some(reason) = removal_blocker(&frame.meta, meta, self.euid) {
                return Err(blocked(self.shown(relative), reason));
            }
            outcome.files_removed += 1;
            return Ok(());
        }
        match self.backend.unlink_at(&frame.dir, name) {
            Ok(()) => outcome.files_removed += 1,
            // Removed by someone else meanwhile: not ours to count.
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => {}
            Err(cause) => {
                return Err(JetsamError::Io {
                    path: self.shown(relative),
                    source: cause,
                });
            }
        }
        Ok(())
    }

    /// Deals with a directory: refuses it, or opens it and returns its
    /// frame, marked junk if it is (or lies inside) a junk directory.
    fn visit_directory(
        &self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
        meta: Meta,
        relative: PathBuf,
        phase: Phase,
    ) -> Result<Option<Frame<B::Dir>>> {
        let shown = self.shown(&relative);
        let refuse = |reason: NonJunkReason| {
            Err(JetsamError::ContainsNonJunk {
                path: shown.clone(),
                reason,
            })
        };
        // Inside a junk directory every subdirectory is junk too. Elsewhere
        // the directory rules decide; an unlisted directory is entered only
        // by a recursive removal.
        let junk = frame.junk
            || match classify_directory_bytes(name.as_encoded_bytes()) {
                NameVerdict::Junk(_) => true,
                NameVerdict::Unsafe(rule) => return refuse(NonJunkReason::Unsafe(rule)),
                _ if !self.recursive => return refuse(NonJunkReason::Subdirectory),
                _ => false,
            };
        // Another file system is never entered, junk directory or not.
        if different_devices(frame.meta.device, meta.device) {
            return refuse(NonJunkReason::MountPoint);
        }
        if phase == Phase::Check
            && let Some(reason) = removal_blocker(&frame.meta, &meta, self.euid)
        {
            return Err(blocked(shown, reason));
        }
        let io_error = |source: io::Error| JetsamError::Io {
            path: shown.clone(),
            source,
        };
        let child = match self.backend.open_dir_at(&frame.dir, name) {
            Ok(child) => child,
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(cause) => return Err(io_error(cause)),
        };
        let entries = self.list_sorted(&child).map_err(&io_error)?;
        // A directory with entries to remove must let this process remove
        // them; an empty one needs only its parent to be writable.
        if phase == Phase::Check && !entries.is_empty() {
            self.backend.check_writable(&child).map_err(&io_error)?;
        }
        Ok(Some(Frame {
            dir: child,
            meta,
            name: name.to_owned(),
            relative,
            entries,
            next: 0,
            relists: 0,
            junk,
        }))
    }

    /// Removes the directory of `frame`, whose entries are all dealt with,
    /// from `container`. Returns the frame, listed again, if something
    /// appeared in the directory meanwhile.
    fn finish(
        &self,
        container: &B::Dir,
        mut frame: Frame<B::Dir>,
        outcome: &mut RemoveOutcome,
    ) -> Result<Option<Frame<B::Dir>>> {
        match self.backend.rmdir_at(container, &frame.name) {
            Ok(()) => {
                outcome.directories_removed += 1;
                Ok(None)
            }
            // Removed by someone else meanwhile: nothing to do.
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(None),
            // Not empty: something arrived after the listing. List again and
            // let the loop deal with the newcomers like any other entry.
            Err(cause) if is_not_empty(&cause) && frame.relists < MAX_RELISTS => {
                frame.entries = self
                    .list_sorted(&frame.dir)
                    .map_err(|source| JetsamError::Io {
                        path: self.shown(&frame.relative),
                        source,
                    })?;
                frame.next = 0;
                frame.relists += 1;
                Ok(Some(frame))
            }
            Err(cause) => Err(JetsamError::Io {
                path: self.shown(&frame.relative),
                source: cause,
            }),
        }
    }

    /// Walks the tree rooted at `root` (named `root_name` in `parent`) in
    /// the given phase, returning what was removed (or, when checking, what
    /// would be).
    fn walk(
        &self,
        parent: &B::Dir,
        root: B::Dir,
        root_meta: Meta,
        root_name: &OsStr,
        phase: Phase,
    ) -> Result<RemoveOutcome> {
        let root_error = |source: io::Error| JetsamError::Io {
            path: self.shown(Path::new("")),
            source,
        };
        let entries = self.list_sorted(&root).map_err(&root_error)?;
        if phase == Phase::Check && !entries.is_empty() {
            self.backend.check_writable(&root).map_err(&root_error)?;
        }
        let mut outcome = RemoveOutcome::default();
        // The target is judged entry by entry even if its own name is that
        // of a junk directory (see the module docs).
        let mut stack = vec![Frame {
            dir: root,
            meta: root_meta,
            name: root_name.to_owned(),
            relative: PathBuf::new(),
            entries,
            next: 0,
            relists: 0,
            junk: false,
        }];
        // Each turn takes the deepest open directory and either deals with
        // its next entry or, when it has none left, removes it. An explicit
        // stack rather than recursion keeps a deep tree off the call stack.
        while let Some(mut frame) = stack.pop() {
            let step = if let Some(name) = frame.entries.get(frame.next).cloned() {
                frame.next += 1;
                let visited = self.visit(&frame, &name, phase, &mut outcome);
                if visited.is_ok() {
                    // The directory stays open beneath any subdirectory
                    // just entered.
                    stack.push(frame);
                }
                visited
            } else if phase == Phase::Check {
                // Checking: the directory would be removed; count it.
                outcome.directories_removed += 1;
                Ok(None)
            } else {
                // The directory below on the stack (or the parent of the
                // target) is the one that holds this directory.
                let container = stack.last().map_or(parent, |below| &below.dir);
                self.finish(container, frame, &mut outcome)
            };
            match step {
                Ok(Some(next)) => stack.push(next),
                Ok(None) => {}
                Err(error) => return Err(Self::interrupted(phase, error, outcome)),
            }
        }
        Ok(outcome)
    }
}

/// Opens the parent of the target, and reads the metadata of the parent
/// and of the target, refusing a target that is not a directory, that is
/// listed as an unsafe directory, or that is a mount point.
fn open_target<B: Backend>(
    backend: &B,
    path: &Path,
    target: &Target,
) -> Result<(B::Dir, Meta, Meta)> {
    // The parent is opened following links (a path through a linked folder
    // is still that folder); only the last component is never followed. A
    // parent that does not exist, or that is not a directory, means the
    // target cannot exist either.
    let parent = backend
        .open_dir(&target.parent)
        .map_err(|cause| match cause.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => {
                JetsamError::NotFound(path.to_path_buf())
            }
            _ => JetsamError::Io {
                path: target.parent.clone(),
                source: cause,
            },
        })?;
    let parent_meta = backend.stat_dir(&parent).map_err(|cause| JetsamError::Io {
        path: target.parent.clone(),
        source: cause,
    })?;
    // The target's own metadata, read without following it: a link to a
    // directory is a link, and is refused as not being a directory.
    let root_meta = backend
        .stat_at(&parent, &target.name)
        .map_err(|cause| lstat_error(path, cause))?;
    if root_meta.kind != FileKind::Directory {
        return Err(JetsamError::NotADirectory {
            path: path.to_path_buf(),
            kind: root_meta.kind,
        });
    }
    // A directory listed as unsafe (a volume's .Trashes) is never removed,
    // even when it is the target itself.
    if let NameVerdict::Unsafe(rule) = classify_directory_bytes(target.name.as_encoded_bytes()) {
        return Err(JetsamError::ContainsNonJunk {
            path: path.to_path_buf(),
            reason: NonJunkReason::Unsafe(rule),
        });
    }
    // A target on another device than its parent is a mount point: rmdir
    // would fail (EBUSY) after its contents were gone, so it is refused
    // before anything is touched.
    if different_devices(parent_meta.device, root_meta.device) {
        return Err(JetsamError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::ResourceBusy,
                "it is the mount point of another file system",
            ),
        });
    }
    Ok((parent, parent_meta, root_meta))
}

/// Opens the target directory itself, never following a symbolic link.
///
/// Called once per phase: between the phases the target could have been
/// replaced, and opening it again (still without following links) makes
/// phase 2 work on whatever directory is there now, re-checking all of it.
fn open_root<B: Backend>(
    backend: &B,
    path: &Path,
    parent: &B::Dir,
    target: &Target,
) -> Result<B::Dir> {
    backend
        .open_dir_at(parent, &target.name)
        .map_err(|cause| match cause.kind() {
            io::ErrorKind::NotFound => JetsamError::NotFound(path.to_path_buf()),
            _ => JetsamError::Io {
                path: path.to_path_buf(),
                source: cause,
            },
        })
}

/// Checks the tree at `path` and, if `remove` is set, removes it.
pub(crate) fn run<B: Backend>(
    backend: &B,
    path: &Path,
    recursive: bool,
    remove: bool,
) -> Result<RemoveOutcome> {
    // Find and open the target; every refusal here happens before anything
    // in the tree has been looked at, let alone changed.
    let target = resolve(path)?;
    let (parent, parent_meta, root_meta) = open_target(backend, path, &target)?;
    let walk = Walk {
        backend,
        display: path,
        recursive,
        euid: backend.effective_uid(),
    };

    // Phase 1: the parent must let the directory itself be removed, and
    // then the whole tree is checked.
    backend
        .check_writable(&parent)
        .map_err(|cause| JetsamError::Io {
            path: target.parent.clone(),
            source: cause,
        })?;
    if let Some(reason) = removal_blocker(&parent_meta, &root_meta, walk.euid) {
        return Err(blocked(path.to_path_buf(), reason));
    }
    let root = open_root(backend, path, &parent, &target)?;
    let planned = walk.walk(&parent, root, root_meta, &target.name, Phase::Check)?;
    // check_removable stops here: the counts are what would be removed.
    if !remove {
        return Ok(planned);
    }

    // Phase 2: open the directory again (it must still be a directory and
    // not a link) and remove, checking every entry again.
    let root = open_root(backend, path, &parent, &target)?;
    let root_meta = backend.stat_dir(&root).map_err(|cause| JetsamError::Io {
        path: path.to_path_buf(),
        source: cause,
    })?;
    walk.walk(&parent, root, root_meta, &target.name, Phase::Remove)
}

#[cfg(test)]
mod tests {
    //! Tests of the resolution of targets and of the small helpers; the
    //! algorithm itself is tested in `super::super::tests`.

    use super::*;

    /// A path ending in a normal name splits into its parent and name.
    #[test]
    fn normal_paths_split() {
        let target = resolve(Path::new("a/b")).expect("splits");
        assert_eq!(
            target,
            Target {
                parent: PathBuf::from("a"),
                name: OsString::from("b")
            }
        );
        let target = resolve(Path::new("b")).expect("splits");
        assert_eq!(target.parent, PathBuf::from("."));
        // Trailing separators and interior "." components are ignored.
        let target = resolve(Path::new("a/./b/")).expect("splits");
        assert_eq!(
            target,
            Target {
                parent: PathBuf::from("a"),
                name: OsString::from("b")
            }
        );
        let target = resolve(Path::new("/b")).expect("splits");
        assert_eq!(target.parent, PathBuf::from("/"));
    }

    /// The empty path does not exist; the root cannot be removed.
    #[test]
    fn empty_and_root_paths_are_refused() {
        assert!(matches!(
            resolve(Path::new("")),
            Err(JetsamError::NotFound(_))
        ));
        let refused = resolve(Path::new("/")).expect_err("the root is refused");
        assert!(
            matches!(&refused, JetsamError::Io { source, .. } if source.kind() == io::ErrorKind::InvalidInput),
            "{refused:?}"
        );
    }

    /// A path ending in ".." is made canonical first.
    #[test]
    fn dot_dot_paths_are_made_canonical() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let inner = dir.path().join("x").join("y");
        fs::create_dir_all(&inner).expect("create directories");
        let target = resolve(&inner.join("..")).expect("resolves");
        let expected = fs::canonicalize(dir.path().join("x")).expect("canonical");
        assert_eq!(target.parent.join(&target.name), expected);
        assert!(matches!(
            resolve(&dir.path().join("missing").join("..")),
            Err(JetsamError::NotFound(_))
        ));
    }

    /// Both spellings of "not empty" are recognised, and nothing else is.
    #[test]
    fn not_empty_errors_are_recognised() {
        assert!(is_not_empty(&io::Error::from(
            io::ErrorKind::DirectoryNotEmpty
        )));
        assert!(is_not_empty(&io::Error::from(io::ErrorKind::AlreadyExists)));
        assert!(!is_not_empty(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
    }

    /// Devices differ only when both are known and unequal.
    #[test]
    fn devices_compare_only_when_known() {
        assert!(different_devices(Some(1), Some(2)));
        assert!(!different_devices(Some(1), Some(1)));
        assert!(!different_devices(None, Some(1)));
        assert!(!different_devices(Some(1), None));
    }
}
