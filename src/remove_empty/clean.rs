/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The cleaning of a directory: the walk of clean_dir and check_clean, which
 * removes the junk files of a tree and nothing else, written once for every
 * backend with the machinery of the removal.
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

//! The cleaning of a directory, written once for every [`Backend`].
//!
//! A cleaning removes the junk files of a directory and nothing else: no
//! directory is ever removed, the target included, even an empty one (the
//! owner's decisions of 2nd December 2026, section 5 of the design note of
//! 0.4.0). It reuses the machinery of the removal (`walk.rs`): the target
//! is resolved and opened as a removal opens it, and refused as a removal
//! refuses it (an unsafe folder in any ASCII spelling or by a folder
//! pattern, by its identity, or a folder inside an unsafe folder), but for
//! a root (see "Roots" below); every
//! entry is examined relative to its folder's handle or descriptor and never
//! followed; every folder entered is opened relative to its parent's
//! handle, held (pinned, on Windows) while it is walked, and compared with
//! what was examined; and, where the backend does not pin its folders, the
//! whole chain from the parent of the target down is looked at before
//! every deletion, so that nothing is ever deleted in a folder that has
//! left the tree.
//!
//! # Roots
//!
//! A removal opens its target through its parent, which a root does not
//! have, so it refuses every root. A cleaning never removes its target, and
//! a root cannot be moved or renamed, so it cleans a root, opened directly:
//! another drive (`E:\`, a USB stick, the main use of `clean-dir` on
//! Windows), the root of a share (`\\server\share\`), a volume mounted
//! without a folder (`\\?\Volume{…}\`), with the rules that hold for
//! any target (a share whose listings identify nothing is refused as a
//! removal refuses it). It refuses only **the root of the system** (`/` on
//! Unix; on Windows the root of the drive that holds Windows, as the system
//! reports it, `GetSystemWindowsDirectoryW` and the variable `SystemDrive`,
//! never a letter written here), where a recursive cleaning would sweep the
//! operating system: by its spelling, and by its volume (a `subst` drive or
//! a share of the system drive is the system's root all the same), failing
//! closed where either cannot be told (the decision of the main session of
//! 2nd December 2026, told to the owner). Where folders are not pinned, the
//! look that a cleaning takes at the parent of its target before each
//! deletion is taken at the root itself, by its path.
//!
//! # What is entered
//!
//! - Without `recursive`, the target's own entries alone: no subfolder is
//!   entered, junk folders included.
//! - With it, every subfolder, except an unsafe folder (never entered, in
//!   any spelling or by pattern), a folder on another device or mount
//!   (never crossed into), and a link or a junction (never followed). A
//!   describer folder (`.AppleDouble`, `@eaDir`) is entered only once it is
//!   junk (below).
//!
//! # What is removed
//!
//! - In a **junk folder** (`__pycache__`, `.mypy_cache`; met inside the
//!   target), every regular file, at any depth, whatever its name, and an
//!   unsafe-named folder inside it is entered like any other; every folder
//!   is kept (the owner's decision 2).
//! - Elsewhere, a regular file that the judgement calls junk: by its name
//!   (and its age, where a rule judges age; with the unsafe option, an
//!   overridable one); a **companion** (`._NAME`) once the file it
//!   accompanies is gone or is junk itself, as in 0.3.1 (and off macOS, by
//!   decision 14, a `._NAME` read with certainty as holding no resource
//!   fork with content); a **describer** judged whole (decision 6): only
//!   once every other entry of its folder is gone or junk and the folder
//!   holds no other subfolder, since every subfolder stays and may be
//!   described. A describer folder that is junk so is emptied of its files
//!   and kept, as a junk folder is; one that is not is not entered.
//!
//! Within each folder, ordinary entries go first, then companions, then
//! describers, as in a removal, so that a companion is judged after what
//! it accompanies and a describer after everything else; each describer is
//! judged on a fresh listing of its folder.
//!
//! # On failure
//!
//! A cleaning carries on (decision 3): every deletion is a single unlink,
//! so a file is removed or untouched; a file that cannot be removed is
//! skipped and its failure recorded; a folder that cannot be opened or
//! listed is skipped and recorded; a folder that moved or was replaced
//! while the walk was inside it is never entered again, its failure
//! recorded (and if the parent of the target moved, the walk stops there,
//! as nothing below it is the cleaning's any more). The result is then a
//! [`JetsamError::IncompleteClean`] that holds what was removed and every
//! failure. A failure before the walk began (the target not found, not a
//! directory, refused, or unreadable) is an error of its own, and nothing
//! has been removed. This is the deliberate difference from the removal,
//! which stops at its first unforeseen failure (decision 5).
//!
//! # The check
//!
//! The check (`check_clean`) walks the same way, removes nothing, and
//! reports what would be removed and every failure that can be predicted
//! (flags, sticky directories, access control lists and, on Windows, the
//! refusals that the check of a removal predicts).

use std::ffi::OsStr;
use std::io;
use std::iter;
use std::path::{Path, PathBuf};

use super::backend::{Backend, removal_blocker};
use super::backend::{Identity, Meta, differ};
use super::walk::{
    Frame, Opened, Phase, Place, Walk, blocked, crosses, deletion_denied, open_target,
    opening_error, resolve_target,
};
use crate::clean::CleanOutcome;
use crate::data::Rule;
use crate::error::{JetsamError, Result};
use crate::is_junk::{
    FileKind, Judge, NameVerdict, Neighbour, accompanied_name, classify_aged,
    classify_directory_bytes, describer_released, disposable_by_name, fork_checked, junk_by_age,
};
use crate::pending::Pending;

/// The refusal of the root of the system as the directory to clean (see
/// "Roots" in the module docs).
pub(crate) const ROOT_CLEANED: &str =
    "the root of the system cannot be cleaned; clean a folder inside it instead";

/// The message of a folder replaced between its status and its opening.
const REPLACED: &str = "it was replaced while it was being examined";

/// What the walk does after an entry.
enum Step<D> {
    /// Go on with the next entry of the same folder.
    Next,
    /// Enter this folder, and come back to the same one after it (boxed:
    /// a frame is large, and the other steps are small).
    Enter(Box<Frame<D>>),
    /// Abandon the folder at this position of the chain (from the target
    /// down), and every folder below it: it has left its place.
    Abandon(usize),
    /// Stop the walk: the parent of the target has left its place.
    Stop,
}

/// Where a look at the chain of folders failed.
enum Level {
    /// At the parent of the target.
    Parent,
    /// At the folder at this position of the chain, from the target down.
    Folder(usize),
}

/// One cleaning of one tree.
struct Cleaning<'w, 'a, B: Backend> {
    /// The machinery of the removal, with the judge and the place of the
    /// parent.
    walk: &'w Walk<'a, B>,
    /// Whether files are removed (`clean_dir`) or only counted
    /// (`check_clean`).
    remove: bool,
    /// The files removed, or that would be.
    outcome: CleanOutcome,
    /// Every failure, in the order met.
    failures: Vec<JetsamError>,
}

impl<B: Backend> Cleaning<'_, '_, B> {
    /// The judge of the cleaning.
    fn judge(&self) -> Judge {
        self.walk.judge
    }

    /// Records a failure, and goes on.
    fn fail(&mut self, failure: JetsamError) {
        self.failures.push(failure);
    }

    /// Walks the tree from `root`, held in `parent` (`None` for a root of a
    /// file system, which has none): each turn takes the deepest open
    /// folder and deals with its next entry; a folder whose entries are all
    /// dealt with is left (its handle closed), never removed. An explicit
    /// stack keeps a deep tree off the call stack.
    fn walk_tree(&mut self, parent: Option<&B::Dir>, root: Frame<B::Dir>) {
        let mut stack = vec![root];
        while let Some(mut frame) = stack.pop() {
            let Some(name) = frame.entries.get(frame.next).cloned() else {
                // Done with: dropping the frame closes its handle.
                continue;
            };
            frame.next += 1;
            match self.visit(parent, &stack, &frame, &name) {
                Step::Next => stack.push(frame),
                Step::Enter(child) => {
                    stack.push(frame);
                    stack.push(*child);
                }
                // The folder at `level` and everything below it are given
                // up; the walk goes on with the folder that holds it.
                Step::Abandon(level) => stack.truncate(level),
                Step::Stop => return,
            }
        }
    }

    /// Deals with the entry `name` of the folder of `frame`, which the
    /// folders of `above` (from the target down) hold, `parent` holding the
    /// first.
    fn visit(
        &mut self,
        parent: Option<&B::Dir>,
        above: &[Frame<B::Dir>],
        frame: &Frame<B::Dir>,
        name: &OsStr,
    ) -> Step<B::Dir> {
        let relative = frame.relative.join(name);
        let meta = match self.walk.backend.stat_at(&frame.dir, name) {
            Ok(meta) => meta,
            // Gone since it was listed (or being deleted by another
            // program): nothing to clean, unless its folder has left the
            // tree, which a backend that works through paths shows only so
            // (every entry of a folder moved away is gone from its path).
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => {
                return self.after_a_gone_entry(parent, above, frame);
            }
            Err(cause) => {
                let path = self.walk.shown(&relative);
                self.fail(JetsamError::Io {
                    path,
                    source: cause,
                });
                return Step::Next;
            }
        };
        match meta.kind {
            FileKind::RegularFile => self.file(parent, above, frame, name, &meta, &relative),
            FileKind::Directory => self.folder(frame, name, meta, relative),
            // Links, junctions, pipes, sockets, devices: never junk, never
            // followed, kept.
            _ => Step::Next,
        }
    }

    /// Deals with a regular file: removes it (or counts it) if it is junk,
    /// and keeps it otherwise.
    fn file(
        &mut self,
        parent: Option<&B::Dir>,
        above: &[Frame<B::Dir>],
        frame: &Frame<B::Dir>,
        name: &OsStr,
        meta: &Meta,
        relative: &Path,
    ) -> Step<B::Dir> {
        // A file on the list of reboot operations of Windows is never junk,
        // whatever its name or age (see crate::pending): kept, as any file
        // that is not junk is, before its name is judged (as classify).
        if self.walk.held_for_restart(frame, name, meta) {
            return Step::Next;
        }
        let judge = self.judge();
        let bytes = name.as_encoded_bytes();
        let age = judge.age_of(meta.modified, meta.newest);
        // Inside a junk folder every file is junk; elsewhere the judgement
        // decides, companions and describers by what lies beside them.
        let junk = frame.junk
            || match classify_aged(bytes, judge, age) {
                NameVerdict::Junk(_) => true,
                NameVerdict::Companion(rule) => {
                    self.companion_goes(frame, name, rule, meta, relative)
                }
                NameVerdict::Describer(_) => self.describer_goes(frame, name, relative),
                NameVerdict::Unsafe(_) | NameVerdict::Unlisted | NameVerdict::PendingReboot => {
                    false
                }
            };
        if !junk {
            return Step::Next;
        }
        let shown = self.walk.shown(relative);
        // A file judged by its age, or a companion judged by its content,
        // is deleted only if it has not changed since (Backend::unlink_aged).
        let bound =
            !frame.junk && (junk_by_age(bytes, judge, age) || self.walk.read_companion(bytes));
        if !self.remove {
            // The check: the refusals that can be predicted, as the check
            // of a removal predicts them for a file, a bound deletion's
            // among them.
            if let Some(reason) = removal_blocker(&frame.meta, meta, self.walk.euid) {
                self.fail(blocked(shown, reason));
                return Step::Next;
            }
            let checked = if bound {
                self.walk.backend.check_deletable_bound(&frame.dir, name)
            } else {
                self.walk.backend.check_deletable(&frame.dir, name)
            };
            if let Err(failure) = deletion_denied(&shown, checked) {
                self.fail(failure);
                return Step::Next;
            }
            if let Err(cause) = self.walk.backend.check_writable(&frame.dir) {
                self.fail(JetsamError::Io {
                    path: shown,
                    source: cause,
                });
                return Step::Next;
            }
            self.outcome.removed.push(shown);
            return Step::Next;
        }
        // Every folder from the parent of the target down must still be
        // where the cleaning found it, unless the backend pins them.
        if !self.walk.backend.pins_folders()
            && let Some(step) = self.left_its_place(parent, above, frame)
        {
            return step;
        }
        let backend = self.walk.backend;
        let unlinked = if bound {
            backend.unlink_aged(&frame.dir, name, meta.identity(), meta.newest)
        } else {
            backend.unlink_at(&frame.dir, name, meta.identity())
        };
        match unlinked {
            Ok(()) => self.outcome.removed.push(shown),
            // Removed by someone else meanwhile, or held by another program
            // and marked (Windows): not counted, nothing to report.
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => {}
            Err(cause) => self.fail(JetsamError::Io {
                path: shown,
                source: cause,
            }),
        }
        Step::Next
    }

    /// What the walk does after an entry of the folder of `frame` turned
    /// out to be gone: where the backend does not pin its folders, it looks
    /// at the chain, so that a folder that left the tree is reported and
    /// never cleaned again (see [`Self::chain_in_place`]); otherwise, or if
    /// the chain is in place, it goes on.
    fn after_a_gone_entry(
        &mut self,
        parent: Option<&B::Dir>,
        above: &[Frame<B::Dir>],
        frame: &Frame<B::Dir>,
    ) -> Step<B::Dir> {
        if self.walk.backend.pins_folders() {
            return Step::Next;
        }
        self.left_its_place(parent, above, frame)
            .unwrap_or(Step::Next)
    }

    /// Looks at the chain of folders that holds `frame` (see
    /// [`Self::chain_in_place`]), recording the failure where it is not in
    /// place and returning what the walk does then: stop, if the parent of
    /// the target moved; abandon the folder that moved, and those below it,
    /// otherwise. `None` if the chain is in place.
    fn left_its_place(
        &mut self,
        parent: Option<&B::Dir>,
        above: &[Frame<B::Dir>],
        frame: &Frame<B::Dir>,
    ) -> Option<Step<B::Dir>> {
        match self.chain_in_place(parent, above, frame) {
            Ok(()) => None,
            Err((Level::Parent, failure)) => {
                self.fail(failure);
                Some(Step::Stop)
            }
            Err((Level::Folder(level), failure)) => {
                self.fail(failure);
                Some(Step::Abandon(level))
            }
        }
    }

    /// Looks at the chain of folders that holds `frame`: the parent of the
    /// target, by its path (or, for a root, which has no parent, the root
    /// itself), then each folder of `above` and `frame` below it, by its
    /// name in the folder above it (see `Walk::in_place`); returns where it
    /// first fails, with the failure.
    fn chain_in_place(
        &self,
        parent: Option<&B::Dir>,
        above: &[Frame<B::Dir>],
        frame: &Frame<B::Dir>,
    ) -> std::result::Result<(), (Level, JetsamError)> {
        self.walk
            .parent_in_place()
            .map_err(|failure| (Level::Parent, failure))?;
        // A root was looked at by its path, as a parent is: the chain by
        // names begins in it (the first folder of the chain, or the folder
        // of `frame` where it is the root itself).
        let mut container = match parent {
            Some(parent) => parent,
            None => &above.first().unwrap_or(frame).dir,
        };
        let skip = usize::from(parent.is_none());
        for (level, folder) in above.iter().chain(iter::once(frame)).enumerate().skip(skip) {
            match self
                .walk
                .in_place(container, &folder.name, &folder.meta, &folder.relative)
            {
                Ok(true) => {}
                Ok(false) => return Err((Level::Folder(level), self.walk.moved(&folder.relative))),
                Err(failure) => return Err((Level::Folder(level), failure)),
            }
            container = &folder.dir;
        }
        Ok(())
    }

    /// Whether the companion `name` (of the rule `rule`, examined as
    /// `own`) goes: once the file it accompanies is gone, or is junk itself
    /// (judged as a file of its folder is, its own companion or describer
    /// settled in turn), or is a junk or describer folder, stored under
    /// exactly the name the companion implies; off macOS, by decision 14, a
    /// companion that reading shows to hold no resource fork with content.
    /// A failure to look, or to read it, keeps it, and is recorded.
    fn companion_goes(
        &mut self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
        rule: &'static Rule,
        own: &Meta,
        relative: &Path,
    ) -> bool {
        match self.accompanied_released(frame, name, rule) {
            Ok(true) => true,
            Ok(false) if fork_checked(rule, self.judge().host) => {
                match self.walk.read_fork(frame, name, own) {
                    Ok(empty) => empty,
                    // A reading that failed, or that another program held
                    // beyond the limits (see Backend::read_at): kept, and
                    // reported.
                    Err(cause) => self.kept_failing(relative, cause),
                }
            }
            Ok(false) => false,
            Err(cause) => self.kept_failing(relative, cause),
        }
    }

    /// Records the failure `cause` of the entry at `relative`, which is
    /// kept: returns `false`, that it does not go.
    fn kept_failing(&mut self, relative: &Path, cause: io::Error) -> bool {
        let path = self.walk.shown(relative);
        self.fail(JetsamError::Io {
            path,
            source: cause,
        });
        false
    }

    /// Whether what the companion `name` of the rule `rule` accompanies lets
    /// it go: gone, or junk (see [`Self::companion_goes`]).
    fn accompanied_released(
        &mut self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
        rule: &'static Rule,
    ) -> io::Result<bool> {
        let backend = self.walk.backend;
        // classify only gives a Companion verdict to a name with a target.
        let target = accompanied_name(rule, name).unwrap_or_default();
        let meta = match backend.stat_at(&frame.dir, &target) {
            Ok(meta) => meta,
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(cause) => return Err(cause),
        };
        // The file found must be stored under exactly that name: on a
        // case-insensitive volume another spelling is another name.
        let stored = backend
            .list(&frame.dir)?
            .iter()
            .any(|listed| listed.as_encoded_bytes() == target.as_encoded_bytes());
        if !stored {
            return Ok(false);
        }
        Ok(match meta.kind {
            FileKind::RegularFile => self.file_is_junk(frame, &target, &meta)?,
            FileKind::Directory => {
                disposable_by_name(target.as_encoded_bytes(), meta.kind, None, self.judge())
            }
            _ => false,
        })
    }

    /// Whether the regular file `name` of the folder of `frame`, examined
    /// as `meta`, is junk as the cleaning judges it (for the companion that
    /// accompanies it): by its name and age, its own companion or describer
    /// settled in turn.
    fn file_is_junk(
        &mut self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
        meta: &Meta,
    ) -> io::Result<bool> {
        let judge = self.judge();
        // A file on the list of reboot operations of Windows stays, so it
        // keeps its companion (see crate::pending).
        if self.walk.held_for_restart(frame, name, meta) {
            return Ok(false);
        }
        Ok(
            match classify_aged(
                name.as_encoded_bytes(),
                judge,
                judge.age_of(meta.modified, meta.newest),
            ) {
                NameVerdict::Junk(_) => true,
                NameVerdict::Companion(rule) => {
                    self.accompanied_released(frame, name, rule)?
                        || (fork_checked(rule, judge.host)
                            && self.walk.fork_is_empty(frame, name, meta))
                }
                NameVerdict::Describer(_) => describer_released(
                    name.as_encoded_bytes(),
                    &self.neighbours(frame)?,
                    judge,
                    true,
                ),
                NameVerdict::Unsafe(_) | NameVerdict::Unlisted | NameVerdict::PendingReboot => {
                    false
                }
            },
        )
    }

    /// Whether the describer `name` (a file, or a describer folder) of the
    /// folder of `frame` goes, judged whole on a fresh listing of its
    /// folder (see [`describer_released`]: every subfolder stays and keeps
    /// it). A folder that cannot be listed keeps it, and is recorded.
    fn describer_goes(&mut self, frame: &Frame<B::Dir>, name: &OsStr, relative: &Path) -> bool {
        match self.neighbours(frame) {
            Ok(entries) => {
                describer_released(name.as_encoded_bytes(), &entries, self.judge(), true)
            }
            Err(cause) => {
                let path = self.walk.shown(relative);
                self.fail(JetsamError::Io {
                    path,
                    source: cause,
                });
                false
            }
        }
    }

    /// Every entry of the folder of `frame` now, with its kind and times,
    /// read relative to its handle without following anything; an entry
    /// gone since it was listed no longer counts.
    fn neighbours(&self, frame: &Frame<B::Dir>) -> io::Result<Vec<Neighbour>> {
        let backend = self.walk.backend;
        let mut entries = Vec::new();
        for name in backend.list(&frame.dir)? {
            match backend.stat_at(&frame.dir, &name) {
                Ok(meta) => entries.push(Neighbour {
                    kept: meta.kind == FileKind::RegularFile
                        && self.walk.held_for_restart(frame, &name, &meta),
                    name: name.as_encoded_bytes().to_vec(),
                    kind: meta.kind,
                    newest: meta.newest,
                    modified: meta.modified,
                }),
                Err(cause) if cause.kind() == io::ErrorKind::NotFound => {}
                Err(cause) => return Err(cause),
            }
        }
        Ok(entries)
    }

    /// Deals with a folder: enters it when the cleaning may (see the module
    /// docs), and keeps it otherwise; never removes it.
    fn folder(
        &mut self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
        meta: Meta,
        relative: PathBuf,
    ) -> Step<B::Dir> {
        let judge = self.judge();
        if !judge.options.is_recursive() {
            return Step::Next;
        }
        // Inside a junk folder every folder is entered, as junk, whatever
        // its name (the owner's decision 2: an unsafe-named folder inside a
        // junk folder included). Elsewhere the one judgement of folder names
        // decides.
        let junk = frame.junk
            || match classify_directory_bytes(name.as_encoded_bytes(), judge.host) {
                NameVerdict::Junk(_) => true,
                NameVerdict::Describer(_) => {
                    if !self.describer_goes(frame, name, &relative) {
                        return Step::Next;
                    }
                    true
                }
                NameVerdict::Unsafe(_) => return Step::Next,
                NameVerdict::Companion(_) | NameVerdict::Unlisted | NameVerdict::PendingReboot => {
                    false
                }
            };
        self.enter(frame, name, meta, relative, junk)
    }

    /// Opens the folder `name` of the folder of `frame`, examined as
    /// `meta`, and returns its frame to walk, unless it lies on another
    /// file system (never crossed), cannot be opened or listed (recorded),
    /// or was replaced between its examination and its opening (recorded).
    fn enter(
        &mut self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
        meta: Meta,
        relative: PathBuf,
        junk: bool,
    ) -> Step<B::Dir> {
        if crosses(&frame.meta, &meta) {
            return Step::Next;
        }
        let backend = self.walk.backend;
        let shown = self.walk.shown(&relative);
        let child = match backend.open_dir_at(&frame.dir, name) {
            Ok(child) => child,
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Step::Next,
            Err(cause) => {
                self.fail(opening_error(shown, cause));
                return Step::Next;
            }
        };
        // What opened, compared with its parent again (a file system
        // mounted on it meanwhile is never crossed) and with what was
        // examined (a folder put in its place is not judged by a name that
        // is not its own).
        let opened = match backend.stat_dir(&child) {
            Ok(opened) => opened,
            Err(cause) => {
                self.fail(JetsamError::Io {
                    path: shown,
                    source: cause,
                });
                return Step::Next;
            }
        };
        if crosses(&frame.meta, &opened) {
            return Step::Next;
        }
        if differ(meta.inode, opened.inode) {
            self.fail(JetsamError::Io {
                path: shown,
                source: io::Error::other(REPLACED),
            });
            return Step::Next;
        }
        match self.walk.list_ordered(&child, Phase::Remove, junk) {
            Ok(entries) => Step::Enter(Box::new(Frame {
                dir: child,
                meta: opened,
                name: name.to_owned(),
                relative,
                entries,
                next: 0,
                relists: 0,
                junk,
                gated: false,
            })),
            Err(cause) => {
                self.fail(JetsamError::Io {
                    path: shown,
                    source: cause,
                });
                Step::Next
            }
        }
    }
}

/// Cleans the directory at `path` (or, unless `remove`, checks what a
/// cleaning would remove), as `judge` judges, through `backend`.
///
/// # Errors
///
/// - [`JetsamError::NotFound`], [`JetsamError::NotADirectory`]: as a
///   removal's;
/// - [`JetsamError::ContainsNonJunk`] with `Unsafe` or `InsideUnsafe`: the
///   target is, or lies inside, an unsafe folder; nothing was removed;
/// - [`JetsamError::Io`]: the target is the root of the system
///   ([`ROOT_CLEANED`]), or could not be opened or listed; nothing was
///   removed;
/// - [`JetsamError::IncompleteClean`]: the cleaning met failures, and went
///   on; it holds what was removed (or would be) and every failure.
pub(crate) fn run<B: Backend>(
    backend: &B,
    path: &Path,
    judge: Judge,
    remove: bool,
) -> Result<CleanOutcome> {
    // The list of reboot operations of this system, read once (see
    // crate::pending: one that cannot be read makes ages be reckoned by the
    // newest of a file's times).
    let (pending, age_by) = crate::pending::prepare(backend, crate::pending::read_here);
    run_listed(backend, path, judge.reckoning(age_by), remove, pending)
}

/// [`run`], with the list of reboot operations `pending` given (the tests
/// and the conformance cases give their own).
///
/// # Errors
///
/// As [`run`].
pub(crate) fn run_listed<B: Backend>(
    backend: &B,
    path: &Path,
    judge: Judge,
    remove: bool,
    pending: Pending,
) -> Result<CleanOutcome> {
    match resolve_target(path)? {
        Ok(target) => run_below(backend, path, &target, judge, remove, pending),
        Err(root) => {
            // Each root of the system, by its spelling and by its identity
            // as this backend sees it (unknown if it cannot be examined).
            let systems: Vec<SystemRoot> = system_roots()
                .iter()
                .map(|system| SystemRoot {
                    key: root_key(system.as_os_str().as_encoded_bytes()),
                    identity: backend
                        .stat_path(system)
                        .map_or(UNKNOWN, |meta| meta.identity()),
                })
                .collect();
            run_root(backend, path, &root, judge, remove, &systems, pending)
        }
    }
}

/// A root of the system, as a cleaning compares a root with it (see
/// [`is_system_root`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SystemRoot {
    /// Its key (see [`root_key`]).
    pub(crate) key: Option<Vec<u8>>,
    /// Its identity, as the backend sees it.
    pub(crate) identity: Identity,
}

/// An identity of which nothing is known.
const UNKNOWN: Identity = Identity {
    device: None,
    inode: None,
};

/// Cleans the directory `target` (named `path`), which has a parent, the
/// files of `pending` kept.
pub(crate) fn run_below<B: Backend>(
    backend: &B,
    path: &Path,
    target: &super::walk::Target,
    judge: Judge,
    remove: bool,
    pending: Pending,
) -> Result<CleanOutcome> {
    // Refused as a removal refuses its target, but for a mount point: the
    // target is never removed, so the root of a mounted volume is cleaned.
    let Opened {
        parent,
        parent_meta,
        location,
        root_meta,
    } = open_target(backend, path, target, true)?;
    let walk = Walk {
        backend,
        display: path,
        judge,
        euid: backend.effective_uid(),
        place: (!backend.pins_folders()).then(|| Place {
            path: location,
            identity: parent_meta.identity(),
            shown: target.parent.clone(),
        }),
        pending,
    };
    let io_error = |source: io::Error| JetsamError::Io {
        path: path.to_path_buf(),
        source,
    };
    // The target itself, never followed, must be the directory examined.
    let root = backend
        .open_dir_at(&parent, &target.name)
        .map_err(|cause| match cause.kind() {
            io::ErrorKind::NotFound => JetsamError::NotFound(path.to_path_buf()),
            _ => opening_error(path.to_path_buf(), cause),
        })?;
    let opened = backend.stat_dir(&root).map_err(io_error)?;
    if differ(root_meta.inode, opened.inode) {
        return Err(io_error(io::Error::other(REPLACED)));
    }
    clean_from(
        &walk,
        Some(&parent),
        root,
        opened,
        target.name.clone(),
        remove,
    )
}

/// Cleans the root of a file system `root` (named `path`), which has no
/// parent: opened directly, refused if it is a root of the system (one of
/// `systems`; see "Roots" in the module docs), and walked with the root
/// itself in the place of a parent, the files of `pending` kept.
pub(crate) fn run_root<B: Backend>(
    backend: &B,
    path: &Path,
    root: &Path,
    judge: Judge,
    remove: bool,
    systems: &[SystemRoot],
    pending: Pending,
) -> Result<CleanOutcome> {
    let io_error = |source: io::Error| JetsamError::Io {
        path: path.to_path_buf(),
        source,
    };
    let dir = backend.open_dir(root).map_err(|cause| match cause.kind() {
        io::ErrorKind::NotFound => JetsamError::NotFound(path.to_path_buf()),
        _ => opening_error(path.to_path_buf(), cause),
    })?;
    let opened = backend.stat_dir(&dir).map_err(io_error)?;
    if is_system_root(
        root.as_os_str().as_encoded_bytes(),
        opened.identity(),
        systems,
    ) {
        return Err(io_error(io::Error::new(
            io::ErrorKind::InvalidInput,
            ROOT_CLEANED,
        )));
    }
    let walk = Walk {
        backend,
        display: path,
        judge,
        euid: backend.effective_uid(),
        // Where folders are not pinned, the root is looked at by its path
        // before each deletion, as a parent would be: one that another
        // volume has taken the place of is left at once.
        place: (!backend.pins_folders()).then(|| Place {
            path: root.to_path_buf(),
            identity: opened.identity(),
            shown: path.to_path_buf(),
        }),
        pending,
    };
    clean_from(&walk, None, dir, opened, std::ffi::OsString::new(), remove)
}

/// Lists the target `root`, opened as `opened`, and cleans the tree below
/// it through `walk`, `parent` holding it (`None` for a root).
fn clean_from<B: Backend>(
    walk: &Walk<'_, B>,
    parent: Option<&B::Dir>,
    root: B::Dir,
    opened: Meta,
    name: std::ffi::OsString,
    remove: bool,
) -> Result<CleanOutcome> {
    let entries = walk
        .list_ordered(&root, Phase::Remove, false)
        .map_err(|source| JetsamError::Io {
            path: walk.display.to_path_buf(),
            source,
        })?;
    let mut cleaning = Cleaning {
        walk,
        remove,
        outcome: CleanOutcome {
            unsafe_suspended: walk.judge.unsafe_suspended(),
            ..CleanOutcome::default()
        },
        failures: Vec::new(),
    };
    // The target is judged entry by entry, whatever its own name.
    cleaning.walk_tree(
        parent,
        Frame {
            dir: root,
            meta: opened,
            name,
            relative: PathBuf::new(),
            entries,
            next: 0,
            relists: 0,
            junk: false,
            gated: false,
        },
    );
    let Cleaning {
        outcome, failures, ..
    } = cleaning;
    if failures.is_empty() {
        Ok(outcome)
    } else {
        Err(JetsamError::IncompleteClean {
            cleaned: outcome,
            failures,
        })
    }
}

/// The roots of the system, as the system reports them: `/` on Unix; on
/// Windows the root of the drive that holds Windows, from
/// `GetSystemWindowsDirectoryW` and from the variable `SystemDrive`, each
/// that can be had (none, and every root is refused: see
/// [`is_system_root`]).
#[cfg(not(windows))]
fn system_roots() -> Vec<PathBuf> {
    vec![PathBuf::from("/")]
}

/// The roots of the system on Windows (see the other platforms' version).
#[cfg(windows)]
fn system_roots() -> Vec<PathBuf> {
    super::windows::system_roots()
}

/// The key that the root of a file system is compared by, from the encoded
/// bytes of a path on it (`path`), ASCII letters in lower case: `/` for the
/// root of Unix; a drive's letter and colon (`c:`) for a path on a drive,
/// written plainly, verbatim (`\\?\C:\`) or in the form of the NT
/// namespace (`\??\C:\`); `\\server\share` for a path on a share,
/// written plainly or verbatim (`\\?\UNC\server\share`); and the volume's
/// name for a verbatim path of a volume (`volume{…}`). `None` for any other
/// path, which no root of the system is compared equal with by its
/// spelling. Both separators are read, on every platform, so that the
/// decision is tested everywhere.
pub(crate) fn root_key(path: &[u8]) -> Option<Vec<u8>> {
    if !path.is_empty() && path.iter().all(|&byte| byte == b'/') {
        return Some(b"/".to_vec());
    }
    let path: Vec<u8> = path
        .iter()
        .map(|&byte| {
            if byte == b'/' {
                b'\\'
            } else {
                byte.to_ascii_lowercase()
            }
        })
        .collect();
    let verbatim = path
        .strip_prefix(br"\\?\")
        .or_else(|| path.strip_prefix(br"\??\"));
    let (rest, unc) = match verbatim {
        Some(rest) => match rest.strip_prefix(br"unc\") {
            Some(share) => (share, true),
            None => (rest, false),
        },
        None => match path.strip_prefix(br"\\") {
            Some(share) => (share, true),
            None => (path.as_slice(), false),
        },
    };
    if unc {
        let mut names = rest.split(|&byte| byte == b'\\');
        let (server, share) = (names.next()?, names.next()?);
        if server.is_empty() || share.is_empty() {
            return None;
        }
        return Some([br"\\", server, br"\", share].concat());
    }
    match rest {
        [letter, b':', ..] if letter.is_ascii_alphabetic() => Some(vec![*letter, b':']),
        _ if verbatim.is_some() => {
            let name = rest.split(|&byte| byte == b'\\').next()?;
            (!name.is_empty()).then(|| name.to_vec())
        }
        _ => None,
    }
}

/// Whether the root of a file system written `root` (its encoded bytes),
/// of the identity `identity`, is a root of the system, which `systems`
/// gives (see [`SystemRoot`]).
///
/// It is, if its key is a system root's (see [`root_key`]), or if it is
/// the same directory: on the same device, with the same identity on it
/// (`subst X: C:\`, or the share `\\localhost\C$\`, is the root of `C:`;
/// `subst Q: C:\stuff`, the same volume but another directory, is not). A
/// root on another device is not. It fails closed: a root is taken for the
/// system's where its device or the system root's is unknown, or, on the
/// same device, either identity on it is; and every root is, where no root
/// of the system is known.
pub(crate) fn is_system_root(root: &[u8], identity: Identity, systems: &[SystemRoot]) -> bool {
    let key = root_key(root);
    systems.is_empty()
        || systems.iter().any(|system| {
            (key.is_some() && key == system.key)
                || match (identity.device, system.identity.device) {
                    (Some(device), Some(system_device)) => {
                        device == system_device
                            && (identity.inode.is_none()
                                || system.identity.inode.is_none()
                                || identity.inode == system.identity.inode)
                    }
                    _ => true,
                }
        })
}
