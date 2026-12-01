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
//!    - a regular file whose name is junk, or a companion (`._NAME`) or a
//!      describer (`.DS_Store`), which are junk once everything else in
//!      their directory is (see below);
//!    - a directory whose name is a junk directory or a describer
//!      (`.AppleDouble`, `@eaDir`), which is entered and removed whole,
//!      whatever it holds;
//!    - with `recursive`, any other directory, which is entered and judged
//!      entry by entry; without it, such a directory is refused;
//!
//!    and anything else is refused: a file that is not junk, a directory
//!    whose name is listed as unsafe (`.Trashes`), a symbolic link, a
//!    special file, a mount point, a directory that carries named data
//!    streams (Windows). The refusals that can be predicted are predicted
//!    here too: directories this process may not modify, flags, sticky
//!    directories, access control lists, and (Windows) entries that another
//!    program holds open without sharing their deletion. If anything is
//!    refused, the error names the first offending entry and nothing has
//!    been removed.
//! 2. **Remove.** The tree is walked again, and every entry is checked
//!    again at the moment it is removed: only junk is unlinked, and
//!    directories are removed with `rmdir`, which refuses a directory that
//!    is not empty. If an entry appeared after it was listed, the directory
//!    is listed again (a bounded number of times) and the newcomers are
//!    dealt with like any other entry, so junk that a file manager writes
//!    meanwhile does not stop the removal, while anything that is not junk
//!    does. A directory is listed again, or removed, only while it is still
//!    the directory under its name in the directory that holds it: one moved
//!    away is left alone, and one replaced under its name stops the removal
//!    (finding RA2 of the review of the Windows engines).
//!
//! Before anything else, whether the target lies inside a folder listed as
//! unsafe is decided on the path of the very folder opened as its parent,
//! read back from its handle (see `located`).
//!
//! The invariant is that **nothing that is not junk is ever removed**.
//! What cannot be promised on a live file system is that the removal is
//! all or nothing: if the tree changes, or the system refuses an operation
//! that could not be predicted, during phase 2, some junk may already be
//! gone. That is reported as [`JetsamError::Incomplete`], with the count of
//! what was removed.
//!
//! # Companions and describers during a removal
//!
//! A companion `._NAME` holds the metadata of `NAME`, and a describer
//! (`.DS_Store`, `.AppleDouble`, `@eaDir`) holds metadata about the other
//! entries of its directory. In a tree that does not change, both are junk
//! during a removal: whatever they describe is in the same directory, where
//! it must itself pass the check or the whole removal is refused.
//!
//! A tree can change, though, so phase 2 takes the entries of each
//! directory in three groups: ordinary entries first, then companions, then
//! describers, and makes sure of each group as it goes:
//!
//! - just before a companion is unlinked, its `NAME` is looked for again;
//!   if it is there and is not junk (it arrived after the check), the
//!   companion stays and the removal stops
//!   ([`NonJunkReason::Accompanies`]);
//! - before the first describer is removed, the directory is listed again,
//!   and anything that arrived meanwhile is dealt with first, so a
//!   describer goes only when nothing it could describe is left.
//!
//! What remains is the instant between the last look and the removal
//! itself, which no program can close on a live file system.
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
//! The check takes entries in the bytewise order of their names, depth
//! first, so the first offending entry reported is the same every time, and
//! the same as the Python package reports. The removal keeps that order
//! within each of its three groups.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use super::RemoveOutcome;
use super::backend::{Backend, Identity, MOVED, Meta, differ, removal_blocker, same};
use crate::data::{self, Rule};
use crate::error::{JetsamError, NonJunkReason, Result};
use crate::is_junk::{
    FileKind, NameVerdict, classify_bytes, classify_directory_bytes, companion_target,
    disposable_by_name, lstat_error, name_from_bytes,
};

/// The group of an entry in the order of the removal: ordinary entries
/// first, then companions, then describers (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Group {
    /// Anything that is neither a companion nor a describer.
    Ordinary,
    /// A companion file such as `._NAME`.
    Companion,
    /// A describer such as `.DS_Store` or `.AppleDouble`.
    Describer,
}

/// The group of the entry `name`, by its name alone (as a file or as a
/// directory, whichever it turns out to be).
fn group(name: &[u8]) -> Group {
    if matches!(classify_directory_bytes(name), NameVerdict::Describer(_)) {
        return Group::Describer;
    }
    match classify_bytes(name) {
        NameVerdict::Companion(_) => Group::Companion,
        NameVerdict::Describer(_) => Group::Describer,
        _ => Group::Ordinary,
    }
}

/// The unsafe directory rule whose exact name, looked up in `parent`, finds
/// the very directory that `target` describes.
///
/// A volume may reach one directory under many spellings: a case-insensitive
/// one folds Unicode case (`.Traſhes`, with a long s, opens `.Trashes`), and
/// Windows resolves 8.3 short names (`TRASHE~1`). No comparison of names can
/// foresee them all, so the directory each unsafe rule names exactly is
/// compared with the target by identity (device and inode), where the
/// platform gives one.
fn unsafe_by_identity<B: Backend>(
    backend: &B,
    parent: &B::Dir,
    target: &Meta,
) -> Option<&'static Rule> {
    data::directories()
        .iter()
        .filter(|rule| !rule.safe)
        .find(|rule| {
            backend
                .stat_at(parent, OsStr::new(rule.key))
                .is_ok_and(|meta| {
                    meta.kind == FileKind::Directory
                        && same(meta.device, target.device)
                        && same(meta.inode, target.inode)
                })
        })
}

/// The unsafe directory rule whose name equals `name` without regard to
/// ASCII case. The rules compare names exactly, but a case-insensitive
/// volume opens `.Trashes` when asked for `.trashes`, so the refusal of an
/// unsafe target must fail closed on any spelling.
fn unsafe_directory_named(name: &[u8]) -> Option<&'static Rule> {
    data::directories()
        .iter()
        .find(|rule| !rule.safe && rule.key.as_bytes().eq_ignore_ascii_case(name))
}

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

/// The path given, as Windows itself reads it: made absolute and
/// normalised by `GetFullPathNameW` (which `std::path::absolute` calls on
/// Windows), unless it is verbatim (`\\?\`), which Windows takes exactly and
/// which is returned as given.
///
/// Every Win32 program reads `C:\x\album.` as `C:\x\album`: the normalisation
/// strips a single trailing dot from every component, and trailing dots and
/// spaces from the last one, and resolves `.` and `..` by text. The parent
/// of the target is opened by path, through that very normalisation, but
/// the name of the target is opened exactly, relative to the parent's
/// handle; without this step, `album.` would name the folder literally
/// called so (or nothing), not the folder that every other program means
/// (finding PC6 of the review of the Windows engines). A name with a trailing
/// dot or space is reached exactly through a verbatim path, as in Explorer's
/// own tools.
#[cfg(windows)]
fn as_windows_reads(path: &Path) -> io::Result<Cow<'_, Path>> {
    std::path::absolute(path).map(Cow::Owned)
}

/// Elsewhere a path names what its bytes say: nothing is normalised.
#[cfg(not(windows))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is that of the Windows function, which can fail"
)]
fn as_windows_reads(path: &Path) -> io::Result<Cow<'_, Path>> {
    Ok(Cow::Borrowed(path))
}

/// Resolves the path given into the directory to remove.
///
/// The last component is not followed if it is a symbolic link (a link is
/// not a directory). On Windows the path is first read as Windows reads it
/// (see [`as_windows_reads`]). A path that ends in `.`, `..` or a root is
/// then made canonical, because those components name a directory only
/// through another one; the root of a file system is refused.
pub(crate) fn resolve(path: &Path) -> Result<Target> {
    if path.as_os_str().is_empty() {
        return Err(JetsamError::NotFound(path.to_path_buf()));
    }
    let path = as_windows_reads(path).map_err(|cause| lstat_error(path, cause))?;
    let path = path.as_ref();
    if let Some(target) = split(path) {
        return Ok(target);
    }
    // "x/..", "." and the like name a directory only through another one.
    // The system is asked first, following links, whether the path names a
    // directory at all: "file/.." does not, and canonicalize alone answers
    // that differently from one platform to another (macOS drops the ".."
    // against a file by text), so asking first makes every platform say
    // "not found", as the Python package does.
    // A path that leads to something other than a directory is refused by
    // open_target, which examines the target itself.
    fs::metadata(path).map_err(|cause| lstat_error(path, cause))?;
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

/// Whether `child` lies on another file system than `parent`: another
/// device, or (a bind mount of the same file system) another mount.
fn crosses(parent: &Meta, child: &Meta) -> bool {
    differ(parent.device, child.device) || differ(parent.mount, child.mount)
}

/// The reason of a predicted refusal that the system's denial of the
/// deletion foretells (the same words as the Python package's).
const DENIED: &str = "the system denies its deletion (an access control list, for example)";

/// The reason of a predicted refusal that another program's handle without
/// shared deletion foretells: Windows refuses every deletion of an object
/// while such a handle is open, and a console holds its current folder so
/// (the same words as the Python package's).
const IN_USE: &str = "another program holds it open without sharing its deletion (a console's current folder, for example)";

/// Turns the answer of [`Backend::check_deletable`] about the entry shown as
/// `path` into the error of a predicted refusal, each with its own reason.
/// Only a refusal counts: a system that cannot answer the question is not
/// taken to refuse.
fn deletion_denied(path: &Path, answer: io::Result<()>) -> Result<()> {
    // The kind of the refusal is kept: a denial is PermissionDenied, a
    // handle without shared deletion ResourceBusy.
    let kind = match answer {
        Err(cause) => cause.kind(),
        Ok(()) => return Ok(()),
    };
    let reason = match kind {
        io::ErrorKind::PermissionDenied => DENIED,
        io::ErrorKind::ResourceBusy => IN_USE,
        _ => return Ok(()),
    };
    Err(blocked_as(path.to_path_buf(), kind, reason))
}

/// The error for an entry whose removal the check predicts will be refused.
fn blocked(path: PathBuf, reason: &str) -> JetsamError {
    blocked_as(path, io::ErrorKind::PermissionDenied, reason)
}

/// The error for an entry whose removal the check predicts will be refused,
/// with the kind of error that the refusal would bring.
fn blocked_as(path: PathBuf, kind: io::ErrorKind, reason: &str) -> JetsamError {
    JetsamError::Io {
        path,
        source: io::Error::new(kind, reason.to_owned()),
    }
}

/// Where the directory of a frame lies now, as its container sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Still under its name in its container (or the backend cannot tell
    /// otherwise, having no identities), with this identity.
    Here(Identity),
    /// Nothing holds its name any more: someone else removed it, or moved
    /// it away. Either way it is no longer part of the tree, and nothing in
    /// it is touched again.
    Gone,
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
    /// Whether the removal has made sure, by listing the directory again,
    /// that only describers are left in it (see the module docs).
    gated: bool,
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

    /// Lists a directory in the order of `phase`: bytewise by name, and for
    /// the removal of a directory that is not junk as a whole, in the three
    /// groups of the module docs (bytewise within each).
    fn list_ordered(&self, dir: &B::Dir, phase: Phase, junk: bool) -> io::Result<Vec<OsString>> {
        let mut names = self.backend.list(dir)?;
        names.sort_unstable_by(|left, right| left.as_encoded_bytes().cmp(right.as_encoded_bytes()));
        if phase == Phase::Remove && !junk {
            // A stable sort keeps the bytewise order within each group.
            names.sort_by_key(|name| group(name.as_encoded_bytes()));
        }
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
        // decides, and companions and describers count as junk (see the
        // module docs).
        if !frame.junk {
            let reason = match classify_bytes(name.as_encoded_bytes()) {
                // In the removal, a companion is looked at once more, just
                // before it is unlinked.
                NameVerdict::Companion(rule) if phase == Phase::Remove => {
                    self.accompanied(frame, name, rule, relative)?
                }
                NameVerdict::Junk(_) | NameVerdict::Describer(_) | NameVerdict::Companion(_) => {
                    None
                }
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
            // Predict the refusals that flags, sticky directories and access
            // control lists cause.
            if let Some(reason) = removal_blocker(&frame.meta, meta, self.euid) {
                return Err(blocked(self.shown(relative), reason));
            }
            deletion_denied(
                &self.shown(relative),
                self.backend.check_deletable(&frame.dir, name),
            )?;
            outcome.files_removed += 1;
            return Ok(());
        }
        // The file must still be the one just examined: a backend that can
        // bind its deletion to an object (Windows) refuses any other.
        match self.backend.unlink_at(&frame.dir, name, meta.identity()) {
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

    /// Looks, just before the companion `name` is unlinked, for the file it
    /// accompanies: if that file is there and is not junk, it arrived after
    /// the check, and the companion, which holds its metadata, must stay.
    fn accompanied(
        &self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
        rule: &'static Rule,
        relative: &Path,
    ) -> Result<Option<NonJunkReason>> {
        // classify_bytes only gives a Companion verdict to a name with a
        // target, so the empty default never decides anything.
        let target = companion_target(rule, name.as_encoded_bytes()).unwrap_or_default();
        match self.backend.stat_at(&frame.dir, &name_from_bytes(target)) {
            // Gone: the companion accompanies nothing.
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(cause) => Err(JetsamError::Io {
                path: self.shown(relative),
                source: cause,
            }),
            Ok(meta) => {
                // A companion of a companion counts with the files that will
                // go; anything else must be disposable by its own name.
                let disposable = disposable_by_name(target, meta.kind)
                    || (meta.kind == FileKind::RegularFile
                        && matches!(classify_bytes(target), NameVerdict::Companion(_)));
                Ok((!disposable).then_some(NonJunkReason::Accompanies(rule)))
            }
        }
    }

    /// Where the directory of `frame` lies now: what holds its name in
    /// `container` must be the very directory the frame walks (the same
    /// device and inode as the frame's own handle reports now), or the
    /// removal stops with [`MOVED`]; nothing at all under the name is
    /// [`Place::Gone`]. A backend without identities cannot tell, and is
    /// taken at its word (the path-based backend, whose "handle" is the
    /// name itself).
    ///
    /// This is what keeps a relisting inside the tree (finding RA2 of the
    /// review of the Windows engines): a handle follows its directory
    /// wherever it is moved, so a junk folder moved out of the tree in
    /// mid-removal, listed again through its handle, would have whatever was
    /// written there since deleted as junk.
    fn place(&self, container: &B::Dir, frame: &Frame<B::Dir>) -> Result<Place> {
        let io_error = |source: io::Error| JetsamError::Io {
            path: self.shown(&frame.relative),
            source,
        };
        let named = match self.backend.stat_at(container, &frame.name) {
            Ok(meta) => meta.identity(),
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(Place::Gone),
            Err(cause) => return Err(io_error(cause)),
        };
        let own = self
            .backend
            .stat_dir(&frame.dir)
            .map_err(io_error)?
            .identity();
        if named.differs(own) {
            return Err(io_error(io::Error::other(MOVED)));
        }
        Ok(Place::Here(own))
    }

    /// Refuses the directory at `relative` in the tree, open as `dir`, if it
    /// carries named data streams, which would go with it and which no name
    /// can judge (finding RA6 of the review of the Windows engines; the
    /// owner's decision is to refuse them, junk folders included).
    fn refuse_streams(&self, dir: &B::Dir, relative: &Path) -> Result<()> {
        let shown = self.shown(relative);
        match self.backend.named_streams(dir) {
            Ok(false) => Ok(()),
            Ok(true) => Err(JetsamError::ContainsNonJunk {
                path: shown,
                reason: NonJunkReason::NamedStreams,
            }),
            Err(source) => Err(JetsamError::Io {
                path: shown,
                source,
            }),
        }
    }

    /// Lists the directory of `frame`, which `container` holds, again before
    /// its first describer is removed. If only describers are left, the
    /// frame is marked gated and they go; if anything else arrived
    /// meanwhile, it is dealt with first (a bounded number of times), and
    /// the describers wait for the next look. A directory that is no longer
    /// in its place is never listed again: if it has gone, nothing more in
    /// it is touched (its frame is left with nothing to do), and if
    /// something else holds its name, the removal stops.
    fn gate(&self, container: &B::Dir, frame: &mut Frame<B::Dir>) -> Result<()> {
        if self.place(container, frame)? == Place::Gone {
            frame.entries.clear();
            frame.next = 0;
            frame.gated = true;
            return Ok(());
        }
        let shown = self.shown(&frame.relative);
        let entries = self
            .list_ordered(&frame.dir, Phase::Remove, false)
            .map_err(|source| JetsamError::Io {
                path: shown.clone(),
                source,
            })?;
        if entries
            .iter()
            .all(|name| group(name.as_encoded_bytes()) == Group::Describer)
        {
            frame.gated = true;
        } else if frame.relists >= MAX_RELISTS {
            return Err(JetsamError::Io {
                path: shown,
                source: io::Error::other("entries kept arriving in it while it was being removed"),
            });
        } else {
            frame.relists += 1;
        }
        frame.entries = entries;
        frame.next = 0;
        Ok(())
    }

    /// Deals with a directory: refuses it, or opens it and returns its
    /// frame, marked junk if it is (or lies inside) a junk directory or a
    /// describer directory.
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
                NameVerdict::Junk(_) | NameVerdict::Describer(_) => true,
                NameVerdict::Unsafe(rule) => return refuse(NonJunkReason::Unsafe(rule)),
                _ if !self.recursive => return refuse(NonJunkReason::Subdirectory),
                _ => false,
            };
        // Another file system is never entered, junk directory or not.
        if crosses(&frame.meta, &meta) {
            return refuse(NonJunkReason::MountPoint);
        }
        if phase == Phase::Check {
            if let Some(reason) = removal_blocker(&frame.meta, &meta, self.euid) {
                return Err(blocked(shown, reason));
            }
            deletion_denied(&shown, self.backend.check_deletable(&frame.dir, name))?;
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
        // The status read before opening may be stale: a file system
        // mounted on the directory between the two is only seen in the
        // status of what was actually opened, so the device is compared
        // again, and that status is the one the frame keeps.
        let opened = self.backend.stat_dir(&child).map_err(&io_error)?;
        if crosses(&frame.meta, &opened) {
            return refuse(NonJunkReason::MountPoint);
        }
        // Another directory than the one examined was opened: it was
        // replaced in between, and is refused rather than judged by a name
        // that no longer belongs to it.
        if differ(meta.inode, opened.inode) {
            return Err(io_error(io::Error::other(
                "it was replaced while it was being examined",
            )));
        }
        let meta = opened;
        // Its own data streams, in both phases: in the check, so that the
        // refusal comes before anything is removed, and again on entering it
        // in the removal, so that a stream added since stops the removal
        // before the directory is emptied.
        self.refuse_streams(&child, &relative)?;
        let entries = self.list_ordered(&child, phase, junk).map_err(&io_error)?;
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
            gated: false,
        }))
    }

    /// Removes the directory of `frame`, whose entries are all dealt with,
    /// from `container`. Returns the frame, listed again, if something
    /// appeared in the directory meanwhile.
    ///
    /// The directory must still be in its place, before it is removed and
    /// again before it is listed anew (see [`Self::place`]): one that has
    /// gone is left alone, and one whose name something else holds stops
    /// the removal. It must not carry named data streams either.
    fn finish(
        &self,
        container: &B::Dir,
        mut frame: Frame<B::Dir>,
        outcome: &mut RemoveOutcome,
    ) -> Result<Option<Frame<B::Dir>>> {
        // Removed (or moved away) by someone else meanwhile: nothing to do.
        let Place::Here(identity) = self.place(container, &frame)? else {
            return Ok(None);
        };
        self.refuse_streams(&frame.dir, &frame.relative)?;
        match self.backend.rmdir_at(container, &frame.name, identity) {
            Ok(()) => {
                outcome.directories_removed += 1;
                Ok(None)
            }
            // Removed by someone else meanwhile: nothing to do.
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(None),
            // Not empty: something arrived after the listing. List again and
            // let the loop deal with the newcomers like any other entry, but
            // only a directory still in its place: "not empty" may describe
            // a newcomer put under the name of one moved away.
            Err(cause) if is_not_empty(&cause) && frame.relists < MAX_RELISTS => {
                if self.place(container, &frame)? == Place::Gone {
                    return Ok(None);
                }
                frame.entries = self
                    .list_ordered(&frame.dir, Phase::Remove, frame.junk)
                    .map_err(|source| JetsamError::Io {
                        path: self.shown(&frame.relative),
                        source,
                    })?;
                frame.next = 0;
                frame.relists += 1;
                // Newcomers may include describers, which must wait for a
                // fresh look once the rest is dealt with.
                frame.gated = false;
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
        // The target's own data streams, as any directory's.
        self.refuse_streams(&root, Path::new(""))?;
        let entries = self
            .list_ordered(&root, phase, false)
            .map_err(&root_error)?;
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
            gated: false,
        }];
        // Each turn takes the deepest open directory and either deals with
        // its next entry or, when it has none left, removes it. An explicit
        // stack rather than recursion keeps a deep tree off the call stack.
        while let Some(mut frame) = stack.pop() {
            let step = if let Some(name) = frame.entries.get(frame.next).cloned() {
                // Before the first describer of a directory is removed, the
                // directory is listed again (see the module docs), as seen
                // from the directory below it on the stack (or the parent of
                // the target), which holds it.
                if phase == Phase::Remove
                    && !frame.junk
                    && !frame.gated
                    && group(name.as_encoded_bytes()) == Group::Describer
                {
                    let container = stack.last().map_or(parent, |below| &below.dir);
                    if let Err(error) = self.gate(container, &mut frame) {
                        return Err(Self::interrupted(phase, error, outcome));
                    }
                    stack.push(frame);
                    continue;
                }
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

/// The message of the refusal of a target whose parent cannot be located
/// (the same words as the Python package's).
const UNLOCATED: &str = "the folder that holds it cannot be located, so it cannot be shown to lie outside the folders listed as not safe to delete";

/// The path of the parent of the target (`parent`, open, with the status
/// `parent_meta`), on which the walk decides whether the target lies inside
/// an unsafe folder.
///
/// That decision must be taken on the very directory that was opened and
/// will be walked from, never on a second resolution of the path given: a
/// link on the way, swapped by someone who may write to a folder above the
/// target, a path longer than 260 characters that a canonicalisation cannot
/// follow, or an 8.3 short name (`TRASHE~1`) would otherwise let a removal
/// run inside a Trash or a recycle bin (finding RA5 of the review of the
/// Windows engines). So the path is read back from the open handle itself
/// ([`Backend::dir_path`]), links and short names resolved by the system.
/// Where the platform gives no such path, the parent's canonical path is
/// taken instead, and its status, read after the open, must have the very
/// identity of the directory opened (a swap in either direction shows as
/// another identity, refused with [`MOVED`]; what no two looks can see is a
/// swap and a swap back between them). If neither can be had, the removal
/// is refused ([`UNLOCATED`]): the path given is never trusted in their
/// place.
fn located<B: Backend>(
    backend: &B,
    path: &Path,
    target: &Target,
    parent: &B::Dir,
    parent_meta: &Meta,
) -> Result<PathBuf> {
    if let Some(opened) = backend.dir_path(parent) {
        return Ok(opened);
    }
    let refused = |reason: &str| JetsamError::Io {
        path: path.to_path_buf(),
        source: io::Error::other(reason.to_owned()),
    };
    let canonical = fs::canonicalize(&target.parent).map_err(|_| refused(UNLOCATED))?;
    let found = backend
        .stat_path(&canonical)
        .map_err(|_| refused(UNLOCATED))?;
    if parent_meta.identity().differs(found.identity()) {
        return Err(refused(MOVED));
    }
    Ok(canonical)
}

/// Opens the parent of the target, and reads the metadata of the parent
/// and of the target, refusing a target that is not a directory, that is
/// listed as an unsafe directory, that lies inside one, or that is a mount
/// point.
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
    let parent_error = |source: io::Error| JetsamError::Io {
        path: target.parent.clone(),
        source,
    };
    let parent_meta = backend.stat_dir(&parent).map_err(parent_error)?;
    let ancestors = located(backend, path, target, &parent, &parent_meta)?;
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
    // even when it is the target itself, however its name is spelled.
    if let Some(rule) = unsafe_directory_named(target.name.as_encoded_bytes())
        .or_else(|| unsafe_by_identity(backend, &parent, &root_meta))
    {
        return Err(JetsamError::ContainsNonJunk {
            path: path.to_path_buf(),
            reason: NonJunkReason::Unsafe(rule),
        });
    }
    // Nor is anything inside one: the folders of a volume's Trash hold
    // files that people may still restore. The path of the very directory
    // opened decides (see located).
    let enclosing = ancestors
        .components()
        .find_map(|component| match component {
            Component::Normal(name) => unsafe_directory_named(name.as_encoded_bytes()),
            _ => None,
        });
    if let Some(rule) = enclosing {
        return Err(JetsamError::ContainsNonJunk {
            path: path.to_path_buf(),
            reason: NonJunkReason::InsideUnsafe(rule),
        });
    }
    // A target on another device than its parent is a mount point: rmdir
    // would fail (EBUSY) after its contents were gone, so it is refused
    // before anything is touched.
    if differ(parent_meta.device, root_meta.device) {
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

/// Opens the target directory itself, never following a symbolic link,
/// and reads the status of what was opened.
///
/// Called once per phase: between the phases the target could have been
/// replaced, and opening it again (still without following links) makes
/// phase 2 work on whatever directory is there now, re-checking all of it.
/// A file system mounted on the target (seen only in the status of what
/// was opened) is refused before anything on it is touched: rmdir would
/// fail (EBUSY) once its contents were gone.
fn open_root<B: Backend>(
    backend: &B,
    path: &Path,
    parent: &B::Dir,
    parent_meta: &Meta,
    target: &Target,
) -> Result<(B::Dir, Meta)> {
    let io_error = |source: io::Error| JetsamError::Io {
        path: path.to_path_buf(),
        source,
    };
    let root = backend
        .open_dir_at(parent, &target.name)
        .map_err(|cause| match cause.kind() {
            io::ErrorKind::NotFound => JetsamError::NotFound(path.to_path_buf()),
            _ => io_error(cause),
        })?;
    let opened = backend.stat_dir(&root).map_err(io_error)?;
    if crosses(parent_meta, &opened) {
        return Err(io_error(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "it is the mount point of another file system",
        )));
    }
    Ok((root, opened))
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
    deletion_denied(path, backend.check_deletable(&parent, &target.name))?;
    let (root, opened) = open_root(backend, path, &parent, &parent_meta, &target)?;
    // The directory opened must be the one examined: a directory put in its
    // place in between is refused, not judged by a name that is not its own.
    if differ(root_meta.inode, opened.inode) {
        return Err(JetsamError::Io {
            path: path.to_path_buf(),
            source: io::Error::other("it was replaced while it was being examined"),
        });
    }
    let planned = walk.walk(&parent, root, opened, &target.name, Phase::Check)?;
    // check_removable stops here: the counts are what would be removed.
    if !remove {
        return Ok(planned);
    }

    // Phase 2: open the directory again (it must still be a directory and
    // not a link, on the parent's file system) and remove, checking every
    // entry again; whatever directory is there now is checked as it goes.
    let (root, opened) = open_root(backend, path, &parent, &parent_meta, &target)?;
    walk.walk(&parent, root, opened, &target.name, Phase::Remove)
}

#[cfg(test)]
mod tests {
    //! Tests of the resolution of targets and of the small helpers; the
    //! algorithm itself is tested in `super::super::tests`.

    use super::*;

    /// A path ending in a normal name splits into its parent and name; the
    /// path given is split as it is outside Windows, and as Windows reads it
    /// (made absolute) on Windows.
    #[test]
    fn normal_paths_split() {
        let target = split(Path::new("a/b")).expect("splits");
        assert_eq!(
            target,
            Target {
                parent: PathBuf::from("a"),
                name: OsString::from("b")
            }
        );
        let target = split(Path::new("b")).expect("splits");
        assert_eq!(target.parent, PathBuf::from("."));
        // Trailing separators and interior "." components are ignored.
        let target = split(Path::new("a/./b/")).expect("splits");
        assert_eq!(
            target,
            Target {
                parent: PathBuf::from("a"),
                name: OsString::from("b")
            }
        );
        let target = split(Path::new("/b")).expect("splits");
        assert_eq!(target.parent, PathBuf::from("/"));
        let resolved = resolve(Path::new("a/b")).expect("resolves");
        // Each platform's expectation is compiled only there (#[cfg], not
        // cfg!), so neither counts as an untested line on the other.
        #[cfg(not(windows))]
        assert_eq!(resolved, split(Path::new("a/b")).expect("splits"));
        #[cfg(windows)]
        assert!(
            resolved.parent.is_absolute() && resolved.name == "b",
            "{resolved:?}"
        );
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
        // Windows resolves ".." by text, without making the result canonical
        // (it keeps 8.3 short names and has no verbatim prefix), so the two
        // are compared as the system resolves them.
        let resolved = fs::canonicalize(target.parent.join(&target.name)).expect("canonical");
        assert_eq!(resolved, expected);
        // Unix walks the path: nothing is there. Windows resolves ".." by
        // text, so "missing\.." names the folder that holds "missing".
        let missing = resolve(&dir.path().join("missing").join(".."));
        // Each platform's expectation is compiled only there (#[cfg], not
        // cfg!), so neither counts as an untested line on the other.
        #[cfg(windows)]
        assert!(missing.is_ok(), "{missing:?}");
        #[cfg(not(windows))]
        assert!(
            matches!(missing, Err(JetsamError::NotFound(_))),
            "{missing:?}"
        );
    }

    /// A path through a file is not found, whatever ".." follows it, and a
    /// file named with "/." is not a directory.
    #[test]
    fn paths_through_files_are_not_found() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let inner = dir.path().join("inner");
        fs::create_dir(&inner).expect("create a directory");
        fs::write(inner.join("a.temp"), b"").expect("create a file");
        // Unix walks the path and meets a file (ENOTDIR); Windows resolves
        // ".." by text, so "a.temp\.." names the folder that holds it.
        let through = resolve(&inner.join("a.temp").join(".."));
        // Each platform's expectation is compiled only there (#[cfg], not
        // cfg!), so neither counts as an untested line on the other.
        #[cfg(windows)]
        assert!(through.is_ok(), "{through:?}");
        #[cfg(not(windows))]
        assert!(
            matches!(through, Err(JetsamError::NotFound(_))),
            "{through:?}"
        );
    }

    /// A target is read as Windows reads it: a trailing dot or space of a
    /// name is no part of it, as every Win32 program strips it, unless the
    /// path is verbatim (`\\?\`), where every name is taken exactly.
    #[cfg(windows)]
    #[test]
    fn targets_are_read_as_windows_reads_them() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        for given in ["album.", "album ", "album. .", "album..."] {
            let target = resolve(&dir.path().join(given)).expect("resolves");
            assert_eq!(target.name, OsString::from("album"), "{given:?}");
            assert_eq!(target.parent, dir.path(), "{given:?}");
        }
        // A single trailing dot of a folder above goes too.
        let target = resolve(&dir.path().join("folder.").join("album")).expect("resolves");
        assert_eq!(target.parent, dir.path().join("folder"));
        let verbatim = fs::canonicalize(dir.path()).expect("a verbatim path");
        for exact in ["album.", "album "] {
            let target = resolve(&verbatim.join(exact)).expect("resolves");
            assert_eq!(target.name, OsString::from(exact), "{exact:?}");
            assert_eq!(target.parent, verbatim, "{exact:?}");
        }
    }

    /// Only a refusal of the system is a predicted refusal, each with its
    /// own reason: a denial (an access control list), and a handle that
    /// another program holds without sharing the deletion. An answer the
    /// system cannot give (the entry has gone, the question is not
    /// supported) is no refusal. Linux never refuses beforehand, so this is
    /// tested directly.
    #[test]
    fn only_refusals_are_predicted() {
        let path = Path::new("d/x.temp");
        assert!(deletion_denied(path, Ok(())).is_ok());
        for unanswered in [io::ErrorKind::NotFound, io::ErrorKind::Unsupported] {
            assert!(deletion_denied(path, Err(io::Error::from(unanswered))).is_ok());
        }
        for (kind, reason) in [
            (
                io::ErrorKind::PermissionDenied,
                "the system denies its deletion (an access control list, for example)",
            ),
            (
                io::ErrorKind::ResourceBusy,
                "another program holds it open without sharing its deletion (a console's current folder, for example)",
            ),
        ] {
            let refused = deletion_denied(path, Err(io::Error::from(kind))).expect_err("a refusal");
            assert!(
                matches!(&refused, JetsamError::Io { path: shown, source }
                    if shown == path && source.kind() == kind && source.to_string() == reason),
                "{refused:?}"
            );
        }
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
}
