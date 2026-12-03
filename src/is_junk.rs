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
//! [`data`]:
//!
//! 1. an exact **file-name** rule decides alone: it is the most specific
//!    rule there is, and the data may not pair a safe exact name with an
//!    unsafe rule that also matches it (the build refuses such data);
//! 2. otherwise, any **unsafe** rule that matches decides, whether it is a
//!    pattern or the extension: a name is junk only if nothing that matches
//!    it says otherwise;
//! 3. otherwise the first matching safe **pattern** in the data decides;
//! 4. otherwise a safe **extension** rule decides. The extension is the
//!    text after the last dot, compared case-insensitively for ASCII
//!    letters; a name has no extension when it has no dot, when its only
//!    dot is its first character (`.profile`), or when it ends with a dot
//!    (`name.`).
//!
//! A safe rule makes the name junk, an unsafe rule makes it listed but not
//! junk (by the rules alone: the unsafe option, and the age of a file on
//! disk, may let such a file go, as the sections below say), and no rule
//! leaves it unlisted. Two kinds of safe rule make junk conditional, which
//! the name alone cannot settle:
//!
//! - a *companion* pattern (the `AppleDouble` `._NAME` of macOS) makes the
//!   name a [`Companion`](NameVerdict::Companion): junk only when the file
//!   it accompanies is gone or is junk itself;
//! - a *describer* (the `.DS_Store` of the Finder) makes the name a
//!   [`Describer`](NameVerdict::Describer): junk only when every other
//!   entry of its folder is gone or junk, because it holds metadata, such
//!   as Finder comments, about those entries.
//!
//! # The unsafe option
//!
//! With [`Options::allow_unsafe`], a file name whose verdict is
//! [`Unsafe`](NameVerdict::Unsafe) counts as junk **only if every unsafe
//! rule that matches it is overridable** ([`Rule::overridable`]): the
//! judgement fails closed, so a name that an overridable extension and an
//! unsafe pattern that is not overridable both match stays refused, and is
//! then reported with that pattern, the rule that refuses it. An exact
//! file name still decides alone. Without the option nothing changes;
//! folders are never affected; companions and describers are judged as
//! before, with the option deciding only which of the names beside them
//! count as junk. The classifications ([`classify_name`], [`classify`],
//! [`classify_directory_name`]) take no options and report the verdict of
//! the rules alone; the predicates ([`is_junk_name`], [`is_junk_file`])
//! apply the option. On Windows, while the list of reboot operations cannot
//! be read (see `crate::pending`), the option is suspended
//! ([`Judge::allows_unsafe`]): what it alone would let go stays.
//!
//! # The platform rule
//!
//! A companion or a describer rule may name the one platform on which its
//! protection applies ([`Rule::protected_on`]): `.DS_Store` and `._*`, which
//! macOS alone writes and reads, are protected when jetsam runs on macOS,
//! and on every other platform a name they match is plain
//! [`Junk`](NameVerdict::Junk), whatever lies beside it (the owner's
//! decision 7 of 2nd December 2026). `.AppleDouble` and `@eaDir` are
//! protected everywhere: Netatalk and Synology DSM read them on Linux. The
//! judgement takes the platform as an input of its own (a [`Judge`]); only
//! the public functions supply the platform jetsam runs on
//! ([`Platform::current`]), so that the judgement of every platform is
//! tested on every platform.
//!
//! # Reading a companion off macOS
//!
//! A companion rule that names a platform may also say how its companion is
//! read elsewhere ([`Rule::fork_check`]): off macOS a `._NAME` beside a file
//! that stays, which decision 7 alone would make plain junk, is kept unless
//! reading it as an `AppleDouble` file shows, with certainty, that it holds
//! no resource fork with content (the owner's decision 14 of 2nd December
//! 2026: Samba's `vfs_fruit` keeps the resource forks of a Linux server's
//! files in `._NAME` files; see the private module `appledouble`). The name
//! alone cannot be read, so to the judgement of a name such a file is a
//! companion on every platform; an orphaned one is junk everywhere without
//! being read.
//!
//! A `._NAME` judged by its content goes only once its **quiet period** has
//! passed: the newest of its modification, change and creation times must be
//! more than ten minutes old ([`QUIET_PERIOD`]; a time in the future is
//! young), so that a fork that Samba, or a Mac through Samba, is still
//! writing (Samba creates or truncates the file with an empty header and
//! writes the fork afterwards through a descriptor it holds) is never caught
//! between the header and the data (the owner's decision of 2nd December
//! 2026 on finding A2 of the hostile review of 0.4.0). Not on macOS, where
//! the content is never read, and not for an orphaned `._NAME`.
//!
//! # A companion's name and its own rules
//!
//! A name that the companion pattern `._*` matches is a companion first:
//! whatever its own name's unsafe rules allow (a `._report.tmp` old enough
//! by the rule of `.tmp`, a `._Makefile~` that an overridable rule matches,
//! with the unsafe option), it goes only if the companion is released as
//! well, its file gone or junk, or, off macOS, its content read with
//! certainty and its quiet period passed: both must agree, and it fails
//! closed (finding C1 of the hostile review of 0.4.0; [`classify_aged`]).
//! Its own rules are judged first: a name that they refuse is unsafe,
//! whatever lies beside it. And the companion of a file on the list of
//! reboot operations of Windows stays, whatever it holds, on every
//! platform: it is never read (finding L1).
//!
//! # Files judged by their age
//!
//! An unsafe rule that is not overridable may name the age after which a
//! file it matches is junk ([`Rule::junk_after_hours`]), and the age after
//! which it is junk with the unsafe option
//! ([`Rule::overridable_after_hours`]): the extension `tmp` alone, 720
//! hours (30 days) and 48 (2 days), by the owner's decision 9 of 2nd
//! December 2026. A file's age is the time since its last modification (the
//! owner's decision 15; see the private module `age`), and only where the
//! list of reboot operations of Windows cannot be read, the time since the
//! newest of its modification, change and creation times ([`AgeBy`]).
//! A name that several unsafe rules match is junk only if every one of them
//! lets it go, each by its own condition (overridable with the option, or
//! old enough). Only the functions that look at a file on disk know an age;
//! to the judgement of a name alone such a file is unsafe. The current time
//! is an input of the judgement, as the platform is (a [`Judge`]).
//!
//! # How a directory name is decided
//!
//! By the folder rules alone, in this order, wherever a folder is judged
//! (the target of a removal, every folder above it, every folder met
//! inside the tree, and [`classify_directory_name`]):
//!
//! 1. an exact **directory-name** rule decides alone, safe or not;
//! 2. otherwise an **unsafe** directory-name rule whose name equals the
//!    folder's without regard to ASCII case decides (`.trashes` is the
//!    unsafe `.Trashes`); of two that are equal so (`$Recycle.Bin` and
//!    `$RECYCLE.BIN`), the first in the data;
//! 3. otherwise an unsafe **directory pattern** that matches the name
//!    without regard to ASCII case decides (`.Trash-1001` matches
//!    `.Trash-*`), the first in the data;
//! 4. otherwise the folder is unlisted.
//!
//! So when the case of a name leaves any doubt, a removal always refuses
//! and never removes: a case-insensitive volume opens `.Trashes` when asked
//! for `.trashes`. Safe folder rules (junk and describers) match their
//! exact name alone, so `.appledouble` is not the `.AppleDouble` folder,
//! and the data may not hold a safe folder rule that an unsafe one matches
//! in another case (the build refuses it). Only ASCII letters fold: a
//! look-alike outside ASCII (`.Traſhes`, with a long s) is unlisted by
//! name, though a removal still refuses it as its target by its identity.
//! A directory can be a describer too (the `.AppleDouble` folder of
//! Netatalk, the `@eaDir` folder of a Synology NAS).
//!
//! # Files on disk
//!
//! Only a **regular file** is ever junk. Symbolic links are never followed:
//! a link is not junk, whatever its name or its target. [`classify`]
//! settles a companion by looking beside it for the file it accompanies,
//! and a describer by listing its folder.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::age;
use crate::appledouble::{self, Fork};
use crate::data::{self, Platform, Rule};
use crate::error::{JetsamError, NonJunkReason, Result};
use crate::matching::{extension, glob_matches, glob_matches_ignoring_ascii_case};
use crate::options::Options;
use crate::pending::Pending;
use crate::remove_empty::backend::{Excerpt, Identity, MOVED};

/// The verdict on a name, or on a file on disk.
///
/// `#[non_exhaustive]` since 0.4.0, which added
/// [`PendingReboot`](NameVerdict::PendingReboot): a match on it needs an
/// arm for the verdicts a later release may add.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NameVerdict {
    /// The name matches a rule marked safe: a regular file (or, for a
    /// directory rule, a directory) with this name is junk. From a
    /// judgement made with [`Options::allow_unsafe`], the rule may also be
    /// an unsafe one that is overridable, when every unsafe rule that
    /// matches the name is (see [`is_junk_name`]); the classifications,
    /// which take no options, never report that.
    Junk(&'static Rule),
    /// The name matches a rule marked not safe: the name is known, but what
    /// carries it is not junk. A folder name is unsafe under an unsafe
    /// folder rule in any ASCII case (see [`classify_directory_name`]), so
    /// the rule's key may be spelt otherwise than the name (`.Trash` for
    /// `.trash`), or be a directory pattern (`.Trash-*`). From a judgement
    /// made with [`Options::allow_unsafe`], the rule is one that is not
    /// overridable, which refuses the name whatever the option says.
    Unsafe(&'static Rule),
    /// The name is that of a companion file, such as the `AppleDouble` file
    /// `._NAME` that accompanies `NAME`. It is junk only when the file it
    /// accompanies is gone or is junk itself: from
    /// [`classify_name`], which sees the name alone, this means "it
    /// depends"; from [`classify`], which has looked, it means the file it
    /// accompanies is still there and is not junk.
    Companion(&'static Rule),
    /// The name is that of a describer, such as the `.DS_Store` of the
    /// Finder, which holds metadata about the other entries of its folder.
    /// It is junk only when every other entry of its folder is gone or
    /// junk: from [`classify_name`] or [`classify_directory_name`], which
    /// see the name alone, this means "it depends"; from [`classify`],
    /// which has looked, it means something it describes is still there.
    Describer(&'static Rule),
    /// The name matches no rule.
    Unlisted,
    /// The file is named in the system's list of files to rename or delete
    /// at the next restart (Windows' `PendingFileRenameOperations`, where
    /// installers stage the files that they could not replace while they
    /// were in use): it is kept whatever its name or its age, and is never
    /// junk (the owner's decision 15 of 2nd December 2026, as amended).
    /// Only the judgement of a file on disk gives it ([`classify`],
    /// [`is_junk_file`], a removal and a cleaning), never a name alone,
    /// which cannot know the list; only on Windows, the one system that
    /// has it. Where it cannot be told whether a file is listed (neither
    /// its identity nor its final path can be had), it is taken to be.
    PendingReboot,
}

impl NameVerdict {
    /// The verdict that a rule gives on its own, judged for `host`, the
    /// platform the judgement is made for: a companion or a describer whose
    /// protection applies on another platform alone is plain junk (see
    /// [`protected_here`]), unless its rule reads it first
    /// ([`Rule::fork_check`]: it stays a companion by name everywhere).
    const fn of_rule(rule: &'static Rule, host: Option<Platform>) -> Self {
        if !rule.safe {
            Self::Unsafe(rule)
        } else if !protected_here(rule, host) && rule.fork_check.is_none() {
            // A companion that is read where its protection does not apply
            // (decision 14) stays a companion by name: only its content,
            // which a name does not have, can make it junk.
            Self::Junk(rule)
        } else if rule.companion {
            Self::Companion(rule)
        } else if rule.describer {
            Self::Describer(rule)
        } else {
            Self::Junk(rule)
        }
    }

    /// Why a file of this verdict refuses a removal, if it does: a junk
    /// file, a companion and a describer do not (whatever they describe is
    /// in the tree, and must pass the removal's check itself).
    pub(crate) const fn refusal(self) -> Option<NonJunkReason> {
        match self {
            Self::Junk(_) | Self::Describer(_) | Self::Companion(_) => None,
            Self::Unsafe(rule) => Some(NonJunkReason::Unsafe(rule)),
            Self::Unlisted => Some(NonJunkReason::Unlisted),
            Self::PendingReboot => Some(NonJunkReason::PendingReboot),
        }
    }

    /// Why a file of this verdict, of the name `name` and the age `age`,
    /// refuses a removal as `judge` judges, if it does: as
    /// [`refusal`](Self::refusal) says, but where the unsafe option is
    /// suspended (see [`Judge::allows_unsafe`]) and would have made the file
    /// junk, for that reason ([`NonJunkReason::UnsafeSuspended`]), so that
    /// the refusal says why the option did not apply.
    pub(crate) fn refusal_for(
        self,
        name: &[u8],
        judge: Judge,
        age: Option<Duration>,
    ) -> Option<NonJunkReason> {
        match self {
            Self::Unsafe(rule)
                if judge.unsafe_suspended()
                    && classify_aged(name, judge.lifted(), age).is_junk() =>
            {
                Some(NonJunkReason::UnsafeSuspended(rule))
            }
            verdict => verdict.refusal(),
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
            Self::Junk(rule)
            | Self::Unsafe(rule)
            | Self::Companion(rule)
            | Self::Describer(rule) => Some(rule),
            Self::Unlisted | Self::PendingReboot => None,
        }
    }
}

/// Whether the protection of `rule` (as a companion or a describer)
/// applies on `host`, the platform a judgement is made for: everywhere for
/// a rule that names no platform, and on the platform it names alone for
/// one that does (`protected-on`; the owner's decision 7 of 2nd December
/// 2026). `host` is `None` for a platform that no rule can name.
const fn protected_here(rule: &Rule, host: Option<Platform>) -> bool {
    // A rule that names no platform is protected everywhere; one that names
    // macOS, when the judgement is made for macOS. (Platform has one
    // variant today; a rule naming another would be protected only there.)
    match (rule.protected_on, host) {
        (None, _) | (Some(Platform::MacOs), Some(Platform::MacOs)) => true,
        (Some(_), _) => false,
    }
}

/// Whether a companion of `rule` is read before it is kept, as a judgement
/// for `host` makes it: where the rule's protection does not apply and the
/// rule says how (`fork-check`; the owner's decision 14 of 2nd December
/// 2026), a companion beside a file that stays is kept only if it holds a
/// resource fork with content (see [`fork_is_empty`]).
pub(crate) const fn fork_checked(rule: &Rule, host: Option<Platform>) -> bool {
    rule.companion && rule.fork_check.is_some() && !protected_here(rule, host)
}

/// Whether a companion `._NAME`, whose content `read` gives, holds no
/// resource fork with content, read with certainty (the owner's decision
/// 14): `read(offset, len)` returns up to `len` bytes from `offset`, and
/// the file's size. The head of the file is read first, and, where its
/// resource fork is exactly as long as the placeholder that macOS writes,
/// those bytes too, every one compared (see the private module
/// `appledouble`). `false` for anything that is not certain; an error of
/// the reading is returned, and the caller keeps the companion.
pub(crate) fn fork_is_empty(
    mut read: impl FnMut(u64, usize) -> io::Result<(Vec<u8>, u64)>,
) -> io::Result<bool> {
    let (head, size) = read(0, appledouble::HEAD_LIMIT)?;
    Ok(match appledouble::examine(&head, size) {
        Fork::Empty => true,
        Fork::Kept => false,
        Fork::Placeholder { offset } => {
            let (bytes, now) = read(offset, appledouble::BLANK_FORK.len())?;
            // The same file, of the same size, holding the placeholder.
            now == size && appledouble::is_blank(&bytes)
        }
    })
}

/// How long a `._NAME` judged by its content must have been left alone
/// before it goes: the newest of its modification, change and creation times
/// must be more than this old (the owner's decision of 2nd December 2026 on
/// finding A2 of the hostile review of 0.4.0: ten minutes). Samba creates or
/// truncates a `._NAME` with an empty header and writes the fork afterwards,
/// through a descriptor it holds, so a fresh one may be caught between the
/// two; every write makes the file young again.
pub(crate) const QUIET_PERIOD: Duration = Duration::from_secs(600);

/// Whether a file whose newest time is `newest` has passed its quiet period
/// ([`QUIET_PERIOD`]) at the time of `judge`: strictly older than it. A time
/// in the future, or none known, is young (it fails closed).
pub(crate) fn quiet(judge: Judge, newest: Option<SystemTime>) -> bool {
    age::age(newest, judge.now).is_some_and(|age| age > QUIET_PERIOD)
}

/// Reads up to `len` bytes of the regular file at `path` from `offset`, with
/// what the reading's own descriptor or handle says of the file (its size,
/// identity and newest time): the reading of a companion by [`classify`],
/// through the backend of the platform (see `remove_empty::read_beside`).
fn read_file(path: &Path, offset: u64, len: usize) -> io::Result<Excerpt> {
    crate::remove_empty::read_beside(path, offset, len)
}

/// What the judgement of a file on disk read of it from its status: the
/// newest of its modification, change and creation times, and its identity
/// where the standard library gives it (its device and inode on Unix), to
/// which a reading of its content is bound (see [`content_releases`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Examined {
    /// The newest of its times, where known.
    pub(crate) newest: Option<SystemTime>,
    /// Its identity, where known: nothing is compared where it is not.
    pub(crate) identity: Identity,
}

impl Examined {
    /// What `metadata`, read without following links, says of a file whose
    /// newest time, as its age is reckoned, is `newest`.
    pub(crate) fn of(metadata: &fs::Metadata, newest: Option<SystemTime>) -> Self {
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            Identity {
                device: Some(metadata.dev()),
                inode: Some(u128::from(metadata.ino())),
            }
        };
        // The standard library of other platforms gives no identity that
        // is stable; the readings are then bound to each other alone.
        #[cfg(not(unix))]
        let identity = Identity {
            device: None,
            inode: None,
        };
        #[cfg(not(unix))]
        let _ = metadata;
        Self { newest, identity }
    }
}

/// Whether the companion at `path`, examined as `own`, is released by its
/// content, as `judge` judges off macOS (the owner's decision 14): its quiet
/// period passed ([`quiet`]), and read with certainty as holding no resource
/// fork with content ([`fork_is_empty`]), every reading through
/// `read(path, offset, len)` bound to the very file examined: the first to
/// `own` (its identity, where known) and itself quiet, the second to the
/// first (its identity and its newest time), so that a file changed or
/// replaced between the examination and the readings, or between the two
/// readings, is kept (the minor finding of the hostile review of 0.4.0 that
/// `classify` read a `._NAME` twice by its path, bound to nothing). Any
/// failure keeps it.
fn content_releases(
    path: &Path,
    own: &Examined,
    judge: Judge,
    read: impl Fn(&Path, u64, usize) -> io::Result<Excerpt>,
) -> bool {
    if !quiet(judge, own.newest) {
        return false;
    }
    let mut first: Option<(Identity, Option<SystemTime>)> = None;
    fork_is_empty(|offset, len| {
        let excerpt = read(path, offset, len)?;
        let (held_to, unchanged) = match first {
            None => (own.identity, quiet(judge, excerpt.newest)),
            Some((identity, newest)) => (identity, excerpt.newest == newest),
        };
        if excerpt.identity.differs(held_to) || !unchanged {
            return Err(io::Error::other(MOVED));
        }
        first.get_or_insert((excerpt.identity, excerpt.newest));
        Ok((excerpt.bytes, excerpt.size))
    })
    .unwrap_or(false)
}

/// The names that a folder stores, listed once for a judgement and kept for
/// every companion that it settles there (finding Q1 of the hostile review
/// of 0.4.0: each companion listed its whole folder again, and examined
/// every entry of it, so that a folder of 8,000 pairs took minutes).
#[derive(Debug, Default)]
pub(crate) struct Stored {
    /// The names, once listed.
    names: RefCell<Option<HashSet<Vec<u8>>>>,
}

impl Stored {
    /// Whether the folder `dir` stores an entry named exactly `name` (see
    /// [`stored_names`]), listing it the first time it is asked; a folder
    /// that cannot be listed stores nothing that can be relied on (false,
    /// and it is asked again the next time).
    fn holds(&self, dir: &Path, name: &[u8]) -> bool {
        let mut names = self.names.borrow_mut();
        if names.is_none() {
            *names = stored_names(dir);
        }
        names.as_ref().is_some_and(|names| names.contains(name))
    }
}

/// The names that the folder `dir` stores, as encoded bytes, read without
/// examining any entry; `None` if it cannot be listed whole.
///
/// A case-insensitive volume finds `photo.JPG` when asked for `photo.jpg`;
/// the rules compare names exactly, so a verdict must rest on the name the
/// volume stores, never on the spelling that found it.
fn stored_names(dir: &Path) -> Option<HashSet<Vec<u8>>> {
    fs::read_dir(dir)
        .ok()?
        .map(|entry| entry.map(|entry| entry.file_name().as_encoded_bytes().to_vec()))
        .collect::<io::Result<HashSet<_>>>()
        .ok()
}

/// The verdict of the companion named `name`, of the companion rule `rule`,
/// once it is released (its file gone or junk, or, off macOS, its content
/// read): junk, by the unsafe rule that let its own name go where one
/// matched it (a `.tmp` old enough, an overridable rule with the unsafe
/// option: see [`classify_aged`]), as the verdict of such a name has always
/// named it, or else by the companion rule.
fn released(name: &[u8], rule: &'static Rule, host: Option<Platform>) -> NameVerdict {
    match classify_bytes(name, host) {
        NameVerdict::Unsafe(own) => NameVerdict::Junk(own),
        _ => NameVerdict::Junk(rule),
    }
}

/// The companion rule that makes the name `name` a companion, if one does:
/// the first safe companion pattern of the data that matches it and names
/// another file after its prefix (see [`companion_target`]).
///
/// This says what a name **is**, whatever its verdict: `._x.tmp` is a
/// companion by its name, though its own unsafe rule (`.tmp`) decides its
/// classification while it is young. A removal and a cleaning order the
/// entries of a folder by it, so that every companion is judged after what
/// it accompanies (the second hostile review of 0.4.0: ordered by their
/// verdicts, such names were removed before their files), and look by it,
/// inside a junk folder, for the companion of a file or folder on the list
/// of reboot operations of Windows, which stays (finding L1).
pub(crate) fn companion_rule(name: &[u8]) -> Option<&'static Rule> {
    data::patterns().iter().find(|rule| {
        rule.companion
            && rule.safe
            && glob_matches(rule.key.as_bytes(), name)
            && companion_target(rule, name).is_some()
    })
}

/// How names are judged: the options of the caller, and the platform the
/// judgement is made for.
///
/// The platform is an input of its own, so that the judgement of every
/// platform (macOS, where `.DS_Store` and `._NAME` are protected, and every
/// other, where a `.DS_Store` is plain junk and a `._NAME` is read before it
/// goes) is tested on every platform; only the
/// public functions make a judge for the platform jetsam runs on
/// ([`Judge::here`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Judge {
    /// The options of the caller (only `allow_unsafe` changes a verdict).
    pub(crate) options: Options,
    /// The platform the judgement is made for, as the data names platforms
    /// (`None` for one that no rule can name).
    pub(crate) host: Option<Platform>,
    /// The current time, from which the age of a file is reckoned (see
    /// the module docs).
    pub(crate) now: SystemTime,
    /// Which time of a file its age is reckoned from (see [`AgeBy`]).
    pub(crate) age_by: AgeBy,
}

/// Which time of a file its age is reckoned from (the owner's decision 15
/// of 2nd December 2026; see `crate::age`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum AgeBy {
    /// Its last modification time: copying tools keep it, so a copied old
    /// file is old, and a file still being written is young however long
    /// ago it was created.
    Modified,
    /// The newest of its modification, change and creation times: where
    /// the list of reboot operations of Windows cannot be read (see
    /// `crate::pending`), a library that an installer staged, which keeps
    /// its build date as its modification time but whose change and
    /// creation times are the moment it was staged, stays young (it fails
    /// closed). The unsafe option is then suspended too (see
    /// [`Judge::allows_unsafe`]).
    Newest,
    /// As [`Newest`](Self::Newest), the unsafe option not suspended: the
    /// judgement that the option would have made, asked only to tell why a
    /// file was refused (see [`NameVerdict::refusal_for`]).
    NewestLifted,
}

impl Judge {
    /// The judgement of the public functions: the caller's options, on the
    /// platform that jetsam runs on, at the time of the clock now (read
    /// once, so that one removal judges every file against one time).
    pub(crate) fn here(options: Options) -> Self {
        Self {
            options,
            host: Platform::current(),
            now: SystemTime::now(),
            age_by: AgeBy::Modified,
        }
    }

    /// The same judgement, its ages reckoned by `age_by` where that is the
    /// newest of the times (an unreadable list of reboot operations: see
    /// `crate::pending`), as it is: the fallback only ever makes files
    /// younger.
    pub(crate) fn reckoning(self, age_by: AgeBy) -> Self {
        if age_by == AgeBy::Newest {
            Self {
                age_by: AgeBy::Newest,
                ..self
            }
        } else {
            self
        }
    }

    /// The age, now, of a file whose last modification time is `modified`
    /// and whose newest time is `newest` (see [`AgeBy`] and [`age::age`]).
    pub(crate) fn age_of(
        self,
        modified: Option<SystemTime>,
        newest: Option<SystemTime>,
    ) -> Option<Duration> {
        match self.age_by {
            AgeBy::Modified => age::age(modified, self.now),
            AgeBy::Newest | AgeBy::NewestLifted => age::age(newest, self.now),
        }
    }

    /// Whether the unsafe option lets overridable rules decide: the caller
    /// gave it, and the list of reboot operations of Windows could be read.
    /// Where it could not, the option is suspended, and only safe junk goes
    /// (the decisions on the review of 2nd December 2026; see
    /// `crate::pending`).
    pub(crate) const fn allows_unsafe(self) -> bool {
        self.options.allows_unsafe() && !matches!(self.age_by, AgeBy::Newest)
    }

    /// Whether the caller gave the unsafe option and it is suspended (see
    /// [`allows_unsafe`](Self::allows_unsafe)).
    pub(crate) const fn unsafe_suspended(self) -> bool {
        self.options.allows_unsafe() && matches!(self.age_by, AgeBy::Newest)
    }

    /// The same judgement, the unsafe option not suspended: what the
    /// caller's option would have made of a file (see [`NameVerdict::refusal_for`]).
    pub(crate) const fn lifted(self) -> Self {
        match self.age_by {
            AgeBy::Newest => Self {
                age_by: AgeBy::NewestLifted,
                ..self
            },
            _ => self,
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

/// The kind of a Windows object, from what its metadata says of it: whether
/// it is a symbolic link (the standard library and the Windows backend call
/// a reparse point whose tag is a name surrogate, a junction included, a
/// symbolic link), its attributes, and whether it is a directory or a file.
///
/// A link is a link before it is anything else; any other reparse point (a
/// cloud placeholder, a deduplicated file) is a reparse point whatever else
/// it claims to be, never entered and never junk; then a directory; then a
/// file. The standard library calls everything that is neither a directory
/// nor a link a file, so the last arm is reached only through the Windows
/// backend, which tells a character device or a pipe apart through an open
/// handle (`GetFileType`): nothing a tree on disk holds, and never junk. The
/// Python package decides in the same order (finding TP11 of the final
/// review of the Windows engines).
///
/// Written once, for [`FileKind::of`] and for the Windows backend, and
/// compiled wherever the tests run, so that every arm is tested on every
/// platform (no test runner holds a placeholder or a device to stage).
#[cfg(any(windows, test))]
pub(crate) const fn windows_kind(
    symlink: bool,
    attributes: u32,
    directory: bool,
    file: bool,
) -> FileKind {
    /// `FILE_ATTRIBUTE_REPARSE_POINT` of `winnt.h`.
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    if symlink {
        FileKind::Symlink
    } else if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        FileKind::ReparsePoint
    } else if directory {
        FileKind::Directory
    } else if file {
        FileKind::RegularFile
    } else {
        FileKind::Other
    }
}

impl FileKind {
    /// The kind of the object that `metadata` (from
    /// [`fs::symlink_metadata`]) describes.
    #[must_use]
    pub fn of(metadata: &fs::Metadata) -> Self {
        let file_type = metadata.file_type();
        // On Windows the attributes decide, in the one function that the
        // Windows backend uses too: junctions and cloud placeholders are
        // reparse points that the standard library may report as
        // directories or files; they are never entered and never junk.
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            windows_kind(
                file_type.is_symlink(),
                metadata.file_attributes(),
                file_type.is_dir(),
                file_type.is_file(),
            )
        }
        #[cfg(not(windows))]
        {
            // A link is a link before it is anything else: its target is
            // never looked at.
            if file_type.is_symlink() {
                return Self::Symlink;
            }
            if file_type.is_dir() {
                return Self::Directory;
            }
            if file_type.is_file() {
                return Self::RegularFile;
            }
            // The special files of Unix, in a table: the first test that holds
            // names the kind. Only exotic objects (union-mount whiteouts), which
            // no ordinary user can create, pass none of them, and are Other.
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                let special = [
                    (file_type.is_fifo(), Self::Fifo),
                    (file_type.is_socket(), Self::Socket),
                    (file_type.is_char_device(), Self::CharDevice),
                    (file_type.is_block_device(), Self::BlockDevice),
                ];
                special
                    .iter()
                    .find(|(holds, _)| *holds)
                    .map_or(Self::Other, |&(_, kind)| kind)
            }
            #[cfg(not(unix))]
            {
                Self::Other
            }
        }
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

/// Classifies a file name given as the bytes the operating system stores,
/// for `host`, the platform the judgement is made for (see
/// [`protected_here`]).
pub(crate) fn classify_bytes(name: &[u8], host: Option<Platform>) -> NameVerdict {
    // 1. An exact file name is the most specific rule there is, and the
    //    build guarantees that no unsafe rule contradicts a safe one.
    if let Some(rule) = data::find_filename_bytes(name) {
        return NameVerdict::of_rule(rule, host);
    }
    // 2. Patterns: any unsafe match decides at once (fail closed); the first
    //    safe match is kept until the extension has had its say.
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
    // 3. An unsafe extension outranks any safe pattern: a broad pattern
    //    such as "._*" must not make junk of "._notes.md.swn", a Vim swap
    //    file holding unsaved work, which the extension "swn" protects.
    let extension_rule = extension(name).and_then(data::find_extension_bytes);
    if let Some(rule) = extension_rule.filter(|rule| !rule.safe) {
        return NameVerdict::Unsafe(rule);
    }
    // 4. A safe pattern, then a safe extension.
    first_safe
        .or(extension_rule)
        .map_or(NameVerdict::Unlisted, |rule| {
            NameVerdict::of_rule(rule, host)
        })
}

/// Whether the unsafe `rule` lets a file that it matches go, for a file of
/// age `age` (`None`: unknown, or a name alone), as `judge` judges: with
/// the unsafe option, if the rule is overridable or the file is older than
/// the rule's `overridable-after-hours`; without it too, if the file is
/// older than its `junk-after-hours` (see the module docs).
fn lets_go(rule: &Rule, judge: Judge, age: Option<Duration>) -> bool {
    let allowing = judge.allows_unsafe();
    (allowing && rule.overridable)
        || age::older_than(age, rule.junk_after_hours)
        || (allowing && age::older_than(age, rule.overridable_after_hours))
}

/// Of the rules that match a file name (`exact`, its exact file-name rule;
/// `patterns`, the patterns that match it, in the order of the data;
/// `extension`, the rule of its extension), the unsafe rule that refuses
/// it: the first that `lets_go` does not let the file go.
///
/// An exact file name decides alone: its own rule refuses the name if it
/// is unsafe and does not let it go, and nothing else is looked at.
/// Otherwise every unsafe pattern and the unsafe extension must let the
/// file go, each by its own condition, for it to count as junk (fail
/// closed); the first that does not, the patterns before the extension as
/// the classification takes them, is the one that refuses. `None` when no
/// rule refuses. A pure function of the rules given, so that every case,
/// those that the shipped data cannot stage included, is tested.
fn refusing_among<'r>(
    exact: Option<&'r Rule>,
    patterns: impl IntoIterator<Item = &'r Rule>,
    extension: Option<&'r Rule>,
    lets_go: impl Fn(&Rule) -> bool,
) -> Option<&'r Rule> {
    if let Some(rule) = exact {
        return (!rule.safe && !lets_go(rule)).then_some(rule);
    }
    patterns
        .into_iter()
        .chain(extension)
        .find(|rule| !rule.safe && !lets_go(rule))
}

/// The unsafe rule that refuses the file name `name` (the bytes the
/// operating system stores), if one does, for a file of age `age` as
/// `judge` judges: [`refusing_among`] over the rules of the data that
/// match the name, each judged by [`lets_go`].
///
/// Asked only of a name whose verdict is [`Unsafe`](NameVerdict::Unsafe):
/// at least one unsafe rule matches it, so `None` means that every one
/// lets the file go.
fn refusing_rule(name: &[u8], judge: Judge, age: Option<Duration>) -> Option<&'static Rule> {
    refusing_among(
        data::find_filename_bytes(name),
        data::patterns()
            .iter()
            .filter(|rule| glob_matches(rule.key.as_bytes(), name)),
        extension(name).and_then(data::find_extension_bytes),
        |rule| lets_go(rule, judge, age),
    )
}

/// Classifies a regular file by its name (the bytes the operating system
/// stores) and its age `age` (`None`: unknown, or a name alone), as `judge`
/// judges: [`classify_bytes`] for its platform, and a name whose verdict is
/// [`Unsafe`](NameVerdict::Unsafe) made [`Junk`](NameVerdict::Junk) (with
/// the rule that decided it) when every unsafe rule that matches it lets
/// the file go (overridable with the unsafe option, or old enough: see
/// [`lets_go`]), or else reported with the rule that refuses it (see
/// [`refusing_among`]). Of the options, only the unsafe option changes a
/// verdict; `recursive` means nothing to a file. Nothing lets a file go
/// without the option or an age, so the verdict is then the
/// classification's, rule for rule.
///
/// A name that its own rules let go, and that a companion pattern (`._*`)
/// also matches, is a [`Companion`](NameVerdict::Companion) of that rule,
/// not junk: it goes only if the companion is released as well (its file
/// gone or junk; off macOS, its content read with certainty and its quiet
/// period passed), whatever its own rules allow (finding C1 of the hostile
/// review of 0.4.0: an old `._report.tmp`, or a `._Makefile~` with the
/// unsafe option, went beside a file that stayed, and with it that file's
/// tags, Finder information or resource fork).
pub(crate) fn classify_aged(name: &[u8], judge: Judge, age: Option<Duration>) -> NameVerdict {
    match classify_bytes(name, judge.host) {
        NameVerdict::Unsafe(rule) => match refusing_rule(name, judge, age) {
            Some(refusing) => NameVerdict::Unsafe(refusing),
            None => companion_rule(name).map_or(NameVerdict::Junk(rule), NameVerdict::Companion),
        },
        verdict => verdict,
    }
}

/// Classifies a file name alone (the bytes the operating system stores),
/// as `judge` judges: [`classify_aged`] without an age, which a name alone
/// cannot have, so that a file judged by its age (`.tmp`) is unsafe here.
pub(crate) fn classify_bytes_with(name: &[u8], judge: Judge) -> NameVerdict {
    classify_aged(name, judge, None)
}

/// Whether the release of the regular file named `name`, of age `age`,
/// rests on its age: an unsafe name that its own rules let go, as `judge`
/// judges, with its age and not without (a companion among them, which
/// goes only if it is released as well: see [`classify_aged`]). The removal
/// then deletes it only if it has not changed since it was examined (see
/// `Backend::unlink_aged`).
pub(crate) fn junk_by_age(name: &[u8], judge: Judge, age: Option<Duration>) -> bool {
    matches!(classify_bytes(name, judge.host), NameVerdict::Unsafe(_))
        && refusing_rule(name, judge, age).is_none()
        && refusing_rule(name, judge, None).is_some()
}

/// Classifies a directory name given as the bytes the operating system
/// stores, for `host`, the platform the judgement is made for: the one
/// judgement of folder names, which every place where a folder is judged
/// uses (see the module docs for the order). No folder rule of the data
/// names a platform, so `host` changes nothing today; it is taken for a
/// folder describer that one day might.
pub(crate) fn classify_directory_bytes(name: &[u8], host: Option<Platform>) -> NameVerdict {
    // 1. An exact rule decides alone, safe or not: it is the most specific
    //    rule there is, and the build refuses a safe one that an unsafe
    //    rule also matches in another case, so it never hides one.
    if let Some(rule) = data::find_directory_bytes(name) {
        return NameVerdict::of_rule(rule, host);
    }
    // 2. An unsafe name in another ASCII case: a case-insensitive volume
    //    opens the unsafe folder itself under this spelling, so it must be
    //    refused as that folder (fail closed). The first in the data of
    //    two that fold alike.
    if let Some(rule) = data::find_unsafe_directory_folded(name) {
        return NameVerdict::Unsafe(rule);
    }
    // 3. An unsafe directory pattern, in any ASCII case, the first in the
    //    data. The schema admits no safe one; were one ever compiled in, it
    //    would decide nothing here, rather than make junk of a folder.
    data::directory_patterns()
        .iter()
        .find(|rule| !rule.safe && glob_matches_ignoring_ascii_case(rule.key.as_bytes(), name))
        .map_or(NameVerdict::Unlisted, NameVerdict::Unsafe)
}

/// The unsafe folder rule that the folder name `name` (the bytes the
/// operating system stores) is judged by, if it is judged unsafe: the rule
/// of [`classify_directory_bytes`] when its verdict is
/// [`Unsafe`](NameVerdict::Unsafe), and nothing otherwise.
///
/// The removal asks this of its target and of every folder above it, which
/// are refused under any ASCII spelling of an unsafe name exactly as a
/// folder met inside the tree is, because all three ask the one judgement.
/// Whether a folder is unsafe does not depend on the platform (only the
/// protection of a safe rule does), so it is asked for none.
pub(crate) fn unsafe_directory_rule(name: &[u8]) -> Option<&'static Rule> {
    match classify_directory_bytes(name, None) {
        NameVerdict::Unsafe(rule) => Some(rule),
        _ => None,
    }
}

/// Whether an entry of a folder may be left to a removal as far as its
/// neighbours are concerned, judged by its stored name, its kind and its
/// age `age` (`None` where it is unknown), as `judge` judges: a regular
/// file whose name is junk (an overridable one with the unsafe option; an
/// old `.tmp`; a `.DS_Store` off macOS) or a describer, or a directory
/// whose name is a junk directory or a describer (folders are never
/// overridable, and never judged by age). Used to settle companions and
/// describers, which depend on what lies beside them.
pub(crate) fn disposable_by_name(
    name: &[u8],
    kind: FileKind,
    age: Option<Duration>,
    judge: Judge,
) -> bool {
    match kind {
        FileKind::RegularFile => matches!(
            classify_aged(name, judge, age),
            NameVerdict::Junk(_) | NameVerdict::Describer(_)
        ),
        FileKind::Directory => matches!(
            classify_directory_bytes(name, judge.host),
            NameVerdict::Junk(_) | NameVerdict::Describer(_)
        ),
        _ => false,
    }
}

/// Classifies a file name (the last component of a path, not a path) by
/// the rules alone, without looking at the file system.
///
/// The name is compared, as the bytes the operating system stores (so a
/// name that is not valid UTF-8 is still classified), with the rules of
/// [`data`]:
///
/// 1. an exact **file-name** rule decides alone;
/// 2. otherwise any **unsafe** pattern or extension that matches decides;
/// 3. otherwise the first matching safe **pattern** decides;
/// 4. otherwise a safe **extension** rule decides: the text after the last
///    dot, compared case-insensitively for ASCII letters only. A name has
///    no extension when it has no dot, when its only dot is its first
///    character (`.profile`), or when it ends with a dot (`name.`).
///
/// A safe rule makes the name [`Junk`](NameVerdict::Junk), an unsafe rule
/// [`Unsafe`](NameVerdict::Unsafe), a safe companion pattern
/// [`Companion`](NameVerdict::Companion) and a safe describer
/// [`Describer`](NameVerdict::Describer) (junk only under a condition that
/// needs [`classify`] to tell), and no rule [`Unlisted`](NameVerdict::Unlisted).
/// The name is judged for the platform this program runs on: off macOS a
/// `.DS_Store` is plain junk (see the platform rule in the documentation of
/// this module, and [`Rule::protected_on`]), and a `._NAME` is a companion
/// on every platform: off macOS only its content, which a name does not
/// have, can make it junk beside a file that stays ([`Rule::fork_check`]).
///
/// A name alone cannot know the list of files that Windows renames or
/// deletes at its next restart, which keeps any file it names (the owner's
/// decision 15): this never answers
/// [`PendingReboot`](NameVerdict::PendingReboot), and a file whose name is
/// junk may yet be kept for that reason. Only the judgement of a file on
/// disk ([`classify`], [`is_junk_file`]) consults the list.
///
/// ```
/// use jetsam::{classify_name, NameVerdict};
///
/// assert!(classify_name("report.TEMP").is_junk());
/// assert!(matches!(classify_name("Cargo.lock"), NameVerdict::Unsafe(_)));
/// assert_eq!(classify_name("main.rs"), NameVerdict::Unlisted);
/// // A describer on macOS alone, where only the Finder reads it.
/// let on_macos = cfg!(target_os = "macos");
/// assert_eq!(matches!(classify_name(".DS_Store"), NameVerdict::Describer(_)), on_macos);
/// assert_eq!(classify_name(".DS_Store").is_junk(), !on_macos);
/// // A companion everywhere, by its name.
/// assert!(matches!(classify_name("._photo.jpg"), NameVerdict::Companion(_)));
/// ```
#[must_use]
pub fn classify_name(name: impl AsRef<OsStr>) -> NameVerdict {
    classify_bytes(name.as_ref().as_encoded_bytes(), Platform::current())
}

/// Classifies a directory name (the last component of a path) by the
/// folder rules alone, exactly as [`remove_empty_dir`](crate::remove_empty_dir)
/// judges its target, the folders above it and every folder it meets:
///
/// 1. an exact **directory-name** rule decides alone;
/// 2. otherwise an **unsafe** directory-name rule whose name equals this one
///    without regard to ASCII case decides (the first in the data of two
///    that are equal so: `$recycle.bin` is `$Recycle.Bin`);
/// 3. otherwise the first unsafe **directory pattern** that matches the name
///    without regard to ASCII case decides (`.Trash-*`);
/// 4. otherwise the name is [`Unlisted`](NameVerdict::Unlisted).
///
/// A junk directory, or a describer directory whose folder holds nothing
/// else that must stay, met inside a tree, is removed whole by
/// [`remove_empty_dir`](crate::remove_empty_dir), whatever it holds
/// (named as its target, it is judged entry by entry); an unsafe one stops
/// it, but inside a junk directory, where everything is junk. Safe rules
/// match their exact name alone; only ASCII letters fold, so a look-alike
/// outside ASCII is unlisted.
///
/// ```
/// use jetsam::{classify_directory_name, NameVerdict};
///
/// assert!(matches!(classify_directory_name("@eaDir"), NameVerdict::Describer(_)));
/// assert_eq!(classify_directory_name("@eadir"), NameVerdict::Unlisted);
/// assert!(matches!(classify_directory_name(".Trashes"), NameVerdict::Unsafe(_)));
/// let NameVerdict::Unsafe(trash) = classify_directory_name(".trash") else {
///     panic!("a case-insensitive volume opens .Trash for .trash");
/// };
/// assert_eq!(trash.key, ".Trash");
/// let NameVerdict::Unsafe(pattern) = classify_directory_name(".Trash-1001") else {
///     panic!("the per-user trash of a Linux desktop");
/// };
/// assert_eq!(pattern.key, ".Trash-*");
/// assert_eq!(classify_directory_name("Photos"), NameVerdict::Unlisted);
/// ```
#[must_use]
pub fn classify_directory_name(name: impl AsRef<OsStr>) -> NameVerdict {
    classify_directory_bytes(name.as_ref().as_encoded_bytes(), Platform::current())
}

/// Whether a file with this name would be junk, by the rules alone, under
/// `options`. A companion or a describer is not junk by name alone.
///
/// With [`Options::allow_unsafe`], a name that only overridable unsafe
/// rules match is junk too (see [`Rule::overridable`]); a name that any
/// unsafe rule that is not overridable also matches is not, and an exact
/// file name decides alone. The option `recursive` means nothing to a name
/// and is ignored.
///
/// A name alone cannot know the list of files that Windows renames or
/// deletes at its next restart, which keeps any file it names (the owner's
/// decision 15): a name that is junk here may name a file that
/// [`is_junk_file`] keeps for that reason.
///
/// ```
/// use jetsam::{is_junk_name, Options};
///
/// let plain = Options::new();
/// let allowing = Options::new().allow_unsafe(true);
/// assert!(is_junk_name("report.TEMP", &plain));
/// // A backup is unsafe, and overridable: junk only with the option.
/// assert!(!is_junk_name("report.bak", &plain));
/// assert!(is_junk_name("report.bak", &allowing));
/// // An Emacs lock is not overridable, whatever else matches the name.
/// assert!(!is_junk_name(".#report.bak", &allowing));
/// // After a crash, a .tmp file can be the only copy of a document.
/// assert!(!is_junk_name("~WRD0001.tmp", &allowing));
/// ```
#[must_use]
pub fn is_junk_name(name: impl AsRef<OsStr>, options: &Options) -> bool {
    classify_bytes_with(name.as_ref().as_encoded_bytes(), Judge::here(*options)).is_junk()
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

/// The name of the file that the companion called `name` accompanies under
/// the companion rule `rule` (of the form `PREFIX*`), as a name the system
/// can be asked about: what follows the prefix, unless that is empty, `.`
/// or `..` (see [`companion_target`], which decides the same on the encoded
/// bytes).
///
/// The name is taken out of the companion's own name as the system stores
/// it, never through text: on Unix its bytes, on Windows its UTF-16 units,
/// which may hold an unpaired surrogate. The engine of Windows rebuilt it
/// from its encoded bytes before, which only valid UTF-8 survives without
/// unsafe code: a companion of a name with an unpaired surrogate (which
/// NTFS allows) was looked for under the empty name, so a removal that its
/// check had promised stopped part-way on a tree that did not change, and
/// `classify` kept the companion where the Python package called it junk
/// (findings WALK-1 and TP1 of the final review of the Windows engines).
pub(crate) fn accompanied_name(rule: &Rule, name: &OsStr) -> Option<OsString> {
    // The schema guarantees the form PREFIX* for companion patterns.
    let prefix = &rule.key[..rule.key.len().saturating_sub(1)];
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let units: Vec<u16> = name.encode_wide().collect();
        let prefix: Vec<u16> = prefix.encode_utf16().collect();
        let target = units.strip_prefix(prefix.as_slice())?;
        // ".", ".." and nothing at all name no file, in units as in bytes.
        (!matches!(target, [] | [0x2E] | [0x2E, 0x2E])).then(|| OsString::from_wide(target))
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let target = name.as_bytes().strip_prefix(prefix.as_bytes())?;
        (!matches!(target, b"" | b"." | b"..")).then(|| OsStr::from_bytes(target).to_owned())
    }
    #[cfg(not(any(unix, windows)))]
    {
        // Elsewhere a name is text: only valid UTF-8 can be cut so.
        let target = name.to_str()?.strip_prefix(prefix)?;
        (!matches!(target, "" | "." | "..")).then(|| OsString::from(target))
    }
}

/// The folder that holds `path`: its parent, or the current directory for a
/// bare name.
fn folder_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// An entry of a folder, as the judgement of a companion or a describer
/// beside it sees it: its stored name, its kind, and its times (its age;
/// see the private module `age`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Neighbour {
    /// The name the folder stores for it (encoded bytes).
    pub(crate) name: Vec<u8>,
    /// Its kind, read without following links.
    pub(crate) kind: FileKind,
    /// The newest of its modification, change and creation times, where
    /// known.
    pub(crate) newest: Option<SystemTime>,
    /// Its last modification time, where known.
    pub(crate) modified: Option<SystemTime>,
    /// Whether it stays whatever its name: a file on the list of reboot
    /// operations of Windows (see `crate::pending`), which a cleaning looks
    /// for; a describer is then kept beside it.
    pub(crate) kept: bool,
}

/// The entries of the folder `dir`, read without following symbolic links,
/// as stored names (encoded bytes) with their kinds and times, each regular
/// file on the list of reboot operations `pending` marked kept (see
/// [`Neighbour::kept`]): a describer stays beside it. `None` if the folder,
/// or any entry still in it, cannot be read: callers then keep whatever
/// they were settling, which is the safe outcome.
fn listing_held(dir: &Path, pending: &Pending) -> Option<Vec<Neighbour>> {
    // DirEntry::metadata never follows a symbolic link.
    let entries = fs::read_dir(dir)
        .ok()?
        .map(|entry| entry.map(|entry| (entry.file_name(), entry.metadata())));
    collect_listing(
        entries,
        |name| held_for_restart(pending, &dir.join(name)),
        |name, metadata| age::of_file(&dir.join(name), metadata),
    )
}

/// Gathers the stored names, kinds and times of the entries of a listing,
/// each given as its name and the result of reading its metadata: `None`
/// if the listing, or the metadata of an entry still there, cannot be
/// read; an entry gone since the folder was read no longer counts. A
/// regular file for which `held` answers `true` (on the list of reboot
/// operations) is kept. The times of each entry are those that `times`
/// gives of its name and metadata (see `age::of_file`).
fn collect_listing(
    entries: impl Iterator<Item = io::Result<(OsString, io::Result<fs::Metadata>)>>,
    held: impl Fn(&OsStr) -> bool,
    times: impl Fn(&OsStr, &fs::Metadata) -> (Option<SystemTime>, Option<SystemTime>),
) -> Option<Vec<Neighbour>> {
    let mut listed = Vec::new();
    for entry in entries {
        let (name, metadata) = entry.ok()?;
        let metadata = match metadata {
            Ok(metadata) => metadata,
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        let kind = FileKind::of(&metadata);
        let (modified, newest) = times(&name, &metadata);
        listed.push(Neighbour {
            kept: kind == FileKind::RegularFile && held(&name),
            name: name.as_encoded_bytes().to_vec(),
            kind,
            newest,
            modified,
        });
    }
    Some(listed)
}

/// Whether the describer named `own` may go, judged whole (the rule of
/// 0.3.1, and the owner's decision 6 of 2nd December 2026) against
/// `entries`, every entry of its folder (itself among them), as `judge`
/// judges: only once nothing it may describe is left beside it.
///
/// Every other entry must be another describer, a junk regular file (an
/// overridable one with the unsafe option, an old enough one where an age
/// decides), a companion (as [`classify_aged`] judges it, with its own
/// rules and its age) that accompanies this describer, nothing, or
/// something itself disposable, or, unless `folders_stay`, a junk or
/// describer folder; a file on the list of reboot operations of Windows,
/// companion or not, keeps it. With `folders_stay` (a cleaning, which removes no
/// folder), any other folder keeps the describer, whatever its name: it
/// stays, and may be described. A link, a special file or anything else
/// that is not junk keeps it. Used by [`classify`] and by `clean_dir`,
/// each with the listing it has.
pub(crate) fn describer_released(
    own: &[u8],
    entries: &[Neighbour],
    judge: Judge,
    folders_stay: bool,
) -> bool {
    let neighbours: HashMap<&[u8], &Neighbour> = entries
        .iter()
        .map(|entry| (entry.name.as_slice(), entry))
        .collect();
    let disposable = |entry: &Neighbour| {
        if entry.kept || (folders_stay && entry.kind == FileKind::Directory) {
            return false;
        }
        disposable_by_name(
            &entry.name,
            entry.kind,
            judge.age_of(entry.modified, entry.newest),
            judge,
        )
    };
    entries.iter().all(|entry| {
        if entry.name == own {
            return true;
        }
        let verdict = (entry.kind == FileKind::RegularFile && !entry.kept).then(|| {
            classify_aged(
                &entry.name,
                judge,
                judge.age_of(entry.modified, entry.newest),
            )
        });
        match verdict {
            // A companion counts if what it accompanies is this describer,
            // is gone, or is itself disposable.
            Some(NameVerdict::Companion(companion)) => companion_target(companion, &entry.name)
                .is_some_and(|target| {
                    target == own
                        || neighbours
                            .get(target)
                            .is_none_or(|&accompanied| disposable(accompanied))
                }),
            _ => disposable(entry),
        }
    })
}

/// Resolves a companion verdict for the file at `path`, examined as `own`,
/// by looking beside it, as `judge` judges, the names of its folder listed
/// once into `stored`: the companion is junk if the file it accompanies is
/// gone, or is a junk regular file, a junk directory, or a describer, or,
/// off macOS, if its content releases it (see [`content_releases`]).
/// Anything else that is there keeps the companion, which would otherwise
/// lose that thing's metadata, and so does a file or a folder on the list
/// of reboot operations `pending`, whatever the companion holds (finding
/// L1).
///
/// While the list cannot be read (see `crate::pending`), it names nothing
/// that can be recognised, and a companion is judged as any other: off
/// macOS it is read, and goes if its quiet period has passed and it holds
/// no resource fork with content. The rules of that state are kept so: the
/// quiet period is always reckoned from the newest of the companion's
/// times, as every age then is, and the reading is no rule of the unsafe
/// option, which is what that state suspends.
fn resolve_companion(
    path: &Path,
    rule: &'static Rule,
    judge: Judge,
    pending: &Pending,
    own: &Examined,
    stored: &Stored,
) -> NameVerdict {
    resolve_companion_with(
        path,
        rule,
        Beside {
            judge,
            pending,
            own,
            stored,
        },
        |accompanied| fs::symlink_metadata(accompanied),
    )
}

/// What the judgement of a companion by [`resolve_companion_with`] works
/// with: the judge, the list of reboot operations, the companion as it was
/// examined, and the names of its folder.
#[derive(Clone, Copy)]
struct Beside<'a> {
    /// How names are judged.
    judge: Judge,
    /// The list of reboot operations of Windows.
    pending: &'a Pending,
    /// The companion, as it was examined.
    own: &'a Examined,
    /// The names of its folder, listed once.
    stored: &'a Stored,
}

/// [`resolve_companion`], reading the status of the accompanied file with
/// `lstat` (the tests pass a failing one: a file that is there but cannot
/// be examined is impossible to stage on a real file system while its
/// companion, in the same folder, can be).
fn resolve_companion_with(
    path: &Path,
    rule: &'static Rule,
    beside: Beside<'_>,
    lstat: impl Fn(&Path) -> io::Result<fs::Metadata>,
) -> NameVerdict {
    let Beside {
        judge,
        pending,
        own: examined,
        stored,
    } = beside;
    let kept = NameVerdict::Companion(rule);
    // classify_bytes only returns Companion for a name with a valid target,
    // which accompanied_name finds the same way, so the target is always
    // found; the defaults are never used, but would name nothing found, and
    // keep the outcome safe if they ever were.
    let name = path.file_name().unwrap_or_default();
    let own_name = accompanied_name(rule, name).unwrap_or_default();
    let target = own_name.as_encoded_bytes();
    let own = path.with_file_name(&own_name);
    let goes = released(name.as_encoded_bytes(), rule, judge.host);
    let disposable = match lstat(&own) {
        // Gone: the companion describes nothing any more.
        Err(cause)
            if matches!(
                cause.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return goes;
        }
        // Present but unreadable: the companion is kept, as nothing can be
        // known about the file it describes.
        Err(_) => return kept,
        // A file on the list of reboot operations stays, and so does its
        // companion, whatever it holds: it is never read (finding L1). So
        // does a folder on the list, which takes its contents with it at
        // the restart (the second hostile review of 0.4.0 found the
        // companion of a listed folder read and deleted off macOS while the
        // files inside it were kept as pending).
        Ok(_) if held_for_restart(pending, &own) => return kept,
        Ok(metadata) => accompanied_disposable(
            &own,
            target,
            FileKind::of(&metadata),
            judge,
            pending,
            stored,
        ),
    };
    // The file found must be stored under exactly the name the companion
    // implies: on a case-insensitive volume "._desktop.ini" finds
    // "Desktop.ini", which the rules do not call junk.
    if disposable && stored.holds(folder_of(path), target) {
        return goes;
    }
    // Off macOS a ._NAME beside a file that stays goes only if it holds no
    // resource fork with content (decision 14), once its quiet period has
    // passed; anything not certain, a failure to read included, keeps it.
    if fork_checked(rule, judge.host) && content_releases(path, examined, judge, read_file) {
        return goes;
    }
    kept
}

/// Whether the file that a companion accompanies, found at `own` under the
/// name `target` and of kind `kind`, lets the companion go, as `judge`
/// judges: a regular file only if it is junk itself (its own companion or
/// describer settled in turn, with the names of the folder `stored`, its age
/// judged where it decides, and not on the list of reboot operations
/// `pending`), a folder only if it is a junk or a describer folder, whose
/// metadata is no more worth keeping than the folder; anything else (a
/// link, a reparse point, a special file) never.
fn accompanied_disposable(
    own: &Path,
    target: &[u8],
    kind: FileKind,
    judge: Judge,
    pending: &Pending,
    stored: &Stored,
) -> bool {
    match kind {
        FileKind::RegularFile => {
            classify_in(own, judge, pending, stored).is_ok_and(NameVerdict::is_junk)
        }
        FileKind::Directory => disposable_by_name(target, FileKind::Directory, None, judge),
        _ => false,
    }
}

/// Resolves a describer verdict for the file at `path` by listing its
/// folder, as `judge` judges: the describer is junk if every other entry is
/// another describer, a junk regular file, a junk directory, or a
/// companion that accompanies nothing that must stay (see
/// [`describer_released`]). Anything else keeps the describer, whose
/// metadata (Finder comments, resource forks, extended attributes) may
/// exist nowhere else.
fn resolve_describer(
    path: &Path,
    rule: &'static Rule,
    judge: Judge,
    pending: &Pending,
) -> NameVerdict {
    resolve_describer_with(path, rule, judge, |dir| listing_held(dir, pending))
}

/// [`resolve_describer`], listing the folder with `list` (the tests pass a
/// failing one: a folder that cannot be listed while a file in it can be
/// examined is staged only with POSIX permissions).
fn resolve_describer_with(
    path: &Path,
    rule: &'static Rule,
    judge: Judge,
    list: impl Fn(&Path) -> Option<Vec<Neighbour>>,
) -> NameVerdict {
    let kept = NameVerdict::Describer(rule);
    let Some(entries) = list(folder_of(path)) else {
        return kept;
    };
    let own = path.file_name().unwrap_or_default().as_encoded_bytes();
    // Junk and describer folders count as disposable here, as a removal,
    // which takes them with the folder, counts them.
    if describer_released(own, &entries, judge, false) {
        NameVerdict::Junk(rule)
    } else {
        kept
    }
}

/// The name by which the file at `path` is to be judged on Windows: the
/// name the file system stores for it.
///
/// The path given may reach a file under another name: Win32 strips
/// trailing dots and spaces from the last component, and resolves 8.3
/// short names (`INDEX~1.TMP` for `index.tmpl`). The stored name is read
/// back from the final path of the open file (canonicalize asks for it with
/// `GetFinalPathNameByHandleW`); if it cannot be, `None` keeps the file (the
/// safe outcome). Elsewhere the name given is the name stored, as far as
/// the rules are concerned.
#[cfg(windows)]
fn judged_name(path: &Path) -> Option<OsString> {
    fs::canonicalize(path)
        .ok()?
        .file_name()
        .map(ToOwned::to_owned)
}

/// Classifies the file at `path`, without following symbolic links, and
/// settles a companion by looking beside it for the file it accompanies,
/// and a describer by listing its folder.
///
/// On Windows, a file named in the system's list of files to rename or
/// delete at the next restart (`PendingFileRenameOperations`) is
/// [`PendingReboot`](NameVerdict::PendingReboot), whatever its name or its
/// age gives, and so is one of which it cannot be told (neither its
/// identity nor its final path can be had: it fails closed); the companion
/// of such a file, and a describer beside it, are kept. The list is read
/// once for each call. A list that cannot be read makes the age of a file
/// that a rule judges by its age the time since the newest of its
/// modification, change and creation times, rather than since its last
/// modification (the owner's decision 15). Off macOS a `._NAME` beside a
/// file that stays is settled by reading it, as [`is_junk_file`] says.
///
/// The classification takes no options: it reports the verdict of the
/// rules alone, and the rule that decided it, which says whether it is
/// [`overridable`](Rule::overridable). [`is_junk_file`] applies the
/// options.
///
/// # Errors
///
/// - [`JetsamError::NotFound`] if nothing exists at `path`;
/// - [`JetsamError::NotAFile`] if `path` names something other than a
///   regular file, such as a directory or a symbolic link;
/// - [`JetsamError::Io`] if the file system cannot be asked, for example for
///   lack of permission.
pub fn classify(path: impl AsRef<Path>) -> Result<NameVerdict> {
    classify_here(path.as_ref(), Options::new())
}

/// Classifies the file at `path` as [`classify`] does, under `options`,
/// with the list of reboot operations of this system, read once (see
/// `crate::pending`): a file on it is
/// [`PendingReboot`](NameVerdict::PendingReboot), and a list that cannot
/// be read makes ages be reckoned from the newest of a file's times. What
/// [`classify`], [`is_junk_file`] and `is-junk-file` answer.
///
/// # Errors
///
/// As [`classify`].
pub(crate) fn classify_here(path: &Path, options: Options) -> Result<NameVerdict> {
    let (pending, age_by) = crate::remove_empty::pending_here();
    classify_listed(path, Judge::here(options).reckoning(age_by), &pending)
}

/// [`classify_listed`] with an empty list of reboot operations: the
/// tests' judgement of a file by its name, its age and what lies beside it
/// alone.
///
/// # Errors
///
/// As [`classify`].
#[cfg(test)]
pub(crate) fn classify_with(path: &Path, judge: Judge) -> Result<NameVerdict> {
    classify_listed(path, judge, &Pending::none())
}

/// Classifies the file at `path` as [`classify`] does, as `judge` judges,
/// with the list of reboot operations `pending`: a regular file on it is
/// [`PendingReboot`](NameVerdict::PendingReboot), whatever verdict its name
/// and age would give, and so is one of which it cannot be told (see
/// `Pending::holds`); a companion of such a file, and a describer beside
/// one, are kept. Otherwise a name that the unsafe option makes junk is
/// junk (see [`classify_aged`]), a file old enough by a rule that judges
/// age is junk, a `.DS_Store` or a `._NAME` off macOS is junk, and
/// companions and describers are settled by the same judge and list, so
/// that an overridable file beside a describer counts as junk there too.
/// What [`is_junk_file`] answers, and what `is-junk-file --unsafe`
/// explains.
///
/// # Errors
///
/// As [`classify`].
pub(crate) fn classify_listed(path: &Path, judge: Judge, pending: &Pending) -> Result<NameVerdict> {
    classify_in(path, judge, pending, &Stored::default())
}

/// [`classify_listed`], with the names of the file's folder listed once
/// into `stored` for every companion that the judgement settles there (a
/// companion of a companion included: finding Q1).
///
/// # Errors
///
/// As [`classify`].
fn classify_in(
    path: &Path,
    judge: Judge,
    pending: &Pending,
    stored: &Stored,
) -> Result<NameVerdict> {
    // symlink_metadata is lstat: the link itself, never its target.
    let metadata = fs::symlink_metadata(path).map_err(|cause| lstat_error(path, cause))?;
    match FileKind::of(&metadata) {
        FileKind::RegularFile if held_for_restart(pending, path) => Ok(NameVerdict::PendingReboot),
        FileKind::RegularFile => {
            // On Windows the stored name may be unknowable (see
            // judged_name). Elsewhere a regular file always has a last
            // component, and it is the name stored.
            #[cfg(windows)]
            let name = judged_name(path);
            #[cfg(not(windows))]
            let name = Some(path.file_name().unwrap_or_default().to_owned());
            let (modified, newest) = age::of_file(path, &metadata);
            let age = judge.age_of(modified, newest);
            // What the status said of it, its newest time as its age is
            // reckoned, to which a reading of its content is bound.
            let examined = Examined::of(&metadata, newest);
            Ok(classify_stored(
                path,
                name.as_deref(),
                Judged {
                    judge,
                    age,
                    examined: &examined,
                },
                pending,
                stored,
            ))
        }
        kind => Err(JetsamError::NotAFile {
            path: path.to_path_buf(),
            kind,
        }),
    }
}

/// How a regular file on disk is judged by [`classify_stored`]: the judge,
/// the file's age, and what its status said of it.
#[derive(Clone, Copy)]
struct Judged<'a> {
    /// How names are judged.
    judge: Judge,
    /// The file's age, where known.
    age: Option<Duration>,
    /// What its status said of it, to which a reading is bound.
    examined: &'a Examined,
}

/// Classifies the regular file at `path` by `name`, the name the file
/// system stores for it, as `judged` says (its age, and what its status said
/// of it), settling a companion or a describer by looking beside it under
/// that name, the names of its folder listed once into `stored`. `None`, a
/// stored name that cannot be known, keeps the file (the safe outcome).
fn classify_stored(
    path: &Path,
    name: Option<&OsStr>,
    judged: Judged<'_>,
    pending: &Pending,
    stored: &Stored,
) -> NameVerdict {
    let Judged {
        judge,
        age,
        examined,
    } = judged;
    let Some(name) = name else {
        return NameVerdict::Unlisted;
    };
    // Settling looks beside the file under the name it is judged by.
    let path = path.with_file_name(name);
    match classify_aged(name.as_encoded_bytes(), judge, age) {
        NameVerdict::Companion(rule) => {
            resolve_companion(&path, rule, judge, pending, examined, stored)
        }
        NameVerdict::Describer(rule) => resolve_describer(&path, rule, judge, pending),
        verdict => verdict,
    }
}

/// Returns `true` if the file at `path` is a junk file that can be safely
/// deleted, under `options`.
///
/// A file is junk if it is a regular file (not a symbolic link, directory
/// or special file) and its name is junk by the rules of [`data`] (see
/// [`classify_name`] for how a name is decided); a companion file is junk
/// if the file it accompanies is gone or is junk itself, and a describer
/// (`.DS_Store`) if every other entry of its folder is gone or junk. A path
/// that does not exist, cannot be examined, or names anything but a regular
/// file is not junk; [`classify`] tells these cases apart.
///
/// A name that the companion pattern `._*` matches is a companion whatever
/// its own unsafe rules allow (an old `._report.tmp`; a `._Makefile~` with
/// the unsafe option): it is junk only if those rules let it go and the
/// companion is released as well. Off macOS a `._NAME` beside a file that
/// stays is junk only if it has been left alone for more than ten minutes
/// (the newest of its times) and reading it shows, with certainty, that it
/// holds no resource fork with content (see the module docs); the
/// companion of a file on Windows' list of reboot operations is kept,
/// whatever it holds.
///
/// With [`Options::allow_unsafe`], a file whose name only overridable
/// unsafe rules match is junk too (see [`is_junk_name`]), and counts as
/// junk beside a companion or a describer. The option `recursive` means
/// nothing to a file and is ignored. A file that a rule judges by its age
/// (`.tmp`: see [`Rule::junk_after_hours`]) is junk once it is old enough,
/// its age being the time since its last modification (the newest of its
/// modification, change and creation times where Windows' list of reboot
/// operations cannot be read, which also suspends the unsafe option).
///
/// The name is judged as given; on a case-insensitive volume, give it as
/// the volume stores it (from a directory listing, for example).
///
/// ```
/// # fn main() -> std::io::Result<()> {
/// use jetsam::{is_junk_file, Options};
///
/// let folder = tempfile::tempdir()?;
/// let draft = folder.path().join("draft.temp");
/// std::fs::write(&draft, b"")?;
/// assert!(is_junk_file(&draft, &Options::new()));
/// // A backup is not junk, unless the unsafe option allows it (on Windows,
/// // while the list of reboot operations can be read).
/// let backup = folder.path().join("report.bak");
/// std::fs::write(&backup, b"")?;
/// assert!(!is_junk_file(&backup, &Options::new()));
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn is_junk_file(path: impl AsRef<Path>, options: &Options) -> bool {
    classify_here(path.as_ref(), *options).is_ok_and(NameVerdict::is_junk)
}

/// Whether the file at `path` is on the list of reboot operations of
/// Windows `pending` (see `crate::pending`): by its identity, or by its
/// final path; taken to be where neither can be had (it fails closed).
/// Never, where the list is empty, and nothing is then read.
fn held_for_restart(pending: &Pending, path: &Path) -> bool {
    !pending.is_empty()
        && pending.holds(
            crate::remove_empty::identity_at(path).unwrap_or(crate::pending::UNKNOWN),
            || fs::canonicalize(path).ok(),
        )
}

#[cfg(test)]
mod tests {
    //! Unit tests of companions, describers and the order in which rules
    //! decide; extension extraction and pattern matching are tested in
    //! `crate::matching`.

    use super::*;

    /// The judgement on macOS, where `.DS_Store` and `._NAME` are
    /// protected, with `options`, now.
    fn mac(options: Options) -> Judge {
        Judge {
            options,
            host: Some(Platform::MacOs),
            now: SystemTime::now(),
            age_by: AgeBy::Modified,
        }
    }

    /// The judgement on every other platform, where they are plain junk,
    /// with `options`, now.
    fn elsewhere(options: Options) -> Judge {
        Judge {
            options,
            host: None,
            now: SystemTime::now(),
            age_by: AgeBy::Modified,
        }
    }

    /// A number of hours, as a duration.
    const fn hours(hours: u64) -> Duration {
        Duration::from_secs(hours * 3_600)
    }

    /// A file examined of which nothing is known: no time, no identity.
    const fn unknown() -> Examined {
        Examined {
            newest: None,
            identity: Identity::UNKNOWN,
        }
    }

    /// The judgement on every other platform with `options`, eleven
    /// minutes from now: every file made just before has passed the quiet
    /// period of a `._NAME` read for its content ([`QUIET_PERIOD`]).
    fn settled(options: Options) -> Judge {
        Judge {
            now: SystemTime::now() + Duration::from_secs(660),
            ..elsewhere(options)
        }
    }

    /// Creates the file `name` in `dir`, holding `content`, last modified
    /// `age` ago.
    fn made(dir: &Path, name: &str, content: &[u8], age: Duration) {
        let path = dir.join(name);
        fs::write(&path, content).expect("create a file");
        let file = fs::File::options()
            .write(true)
            .open(&path)
            .expect("open the file");
        file.set_modified(SystemTime::now() - age)
            .expect("set its modification time");
    }

    /// A name that the companion pattern matches goes only if the companion
    /// is released as well, whatever its own name's unsafe rules allow
    /// (finding C1 of the hostile review of 0.4.0): an old `._report.tmp`
    /// beside a young `report.tmp`, a `._Makefile~` with the unsafe option
    /// beside an unlisted `Makefile~`, a `._site.bak` beside a folder that
    /// stays, a `._.bak` and a `._.#notes.bak` beside files that stay; its
    /// own rules are judged first (a young `._x.tmp` is unsafe, its file gone
    /// or not); released, it is junk by the rule that let its name go.
    #[test]
    fn companions_go_only_when_released_whatever_their_rules_allow() {
        let plain = Options::new();
        let allowing = Options::new().allow_unsafe(true);
        // By name and age.
        for judge in [mac(allowing), elsewhere(allowing)] {
            for name in [&b"._a.bak"[..], b"._Makefile~", b"._.bak", b"._.#notes.bak"] {
                assert!(
                    matches!(classify_aged(name, judge, None), NameVerdict::Companion(rule) if rule.key == "._*"),
                    "{:?}",
                    String::from_utf8_lossy(name)
                );
            }
            assert!(matches!(
                classify_aged(b"._x.tmp", judge, Some(hours(721))),
                NameVerdict::Companion(_)
            ));
        }
        assert!(matches!(
            classify_aged(b"._a.bak", mac(plain), None),
            NameVerdict::Unsafe(rule) if rule.key == "bak"
        ));
        assert!(matches!(
            classify_aged(b"._x.tmp", mac(plain), Some(hours(1))),
            NameVerdict::Unsafe(rule) if rule.key == "tmp"
        ));
        // The release of an old ._x.tmp rests on its age; a young one, or a
        // name junk without its age, does not.
        assert!(junk_by_age(b"._x.tmp", mac(plain), Some(hours(721))));
        assert!(!junk_by_age(b"._x.tmp", mac(plain), Some(hours(1))));
        assert!(!junk_by_age(b"._x.temp", mac(plain), Some(hours(721))));
        // On disk.
        let dir = tempfile::tempdir().expect("a temporary directory");
        let folder = dir.path();
        made(folder, "._report.tmp", b"", hours(721));
        made(folder, "report.tmp", b"", Duration::ZERO);
        made(folder, "._Makefile~", b"", Duration::ZERO);
        made(folder, "Makefile~", b"", Duration::ZERO);
        made(folder, "._site.bak", b"", Duration::ZERO);
        fs::create_dir(folder.join("site.bak")).expect("create a folder");
        made(folder, "._.bak", b"", Duration::ZERO);
        made(folder, ".bak", b"", Duration::ZERO);
        made(folder, "._.#notes.bak", b"", Duration::ZERO);
        made(folder, ".#notes.bak", b"", Duration::ZERO);
        made(folder, "._x.tmp", b"", Duration::ZERO);
        let judged =
            |name: &str, judge: Judge| classify_with(&folder.join(name), judge).expect("a file");
        for judge in [mac(allowing), settled(allowing)] {
            for name in [
                "._report.tmp",
                "._Makefile~",
                "._site.bak",
                "._.bak",
                "._.#notes.bak",
            ] {
                assert!(
                    matches!(judged(name, judge), NameVerdict::Companion(_)),
                    "{name}"
                );
            }
            // A young ._x.tmp whose file is gone: refused by its own rule.
            assert!(matches!(
                judged("._x.tmp", judge),
                NameVerdict::Unsafe(rule) if rule.key == "tmp"
            ));
        }
        // Released: junk by the rule that let its name go.
        fs::remove_file(folder.join("report.tmp")).expect("remove the file");
        fs::remove_file(folder.join(".bak")).expect("remove the file");
        assert!(matches!(
            judged("._report.tmp", mac(plain)),
            NameVerdict::Junk(rule) if rule.key == "tmp"
        ));
        assert!(matches!(
            judged("._.bak", mac(allowing)),
            NameVerdict::Junk(rule) if rule.key == "bak"
        ));
        // Beside an old report.tmp, which goes itself, it goes too.
        made(folder, "report.tmp", b"", hours(721));
        assert!(judged("._report.tmp", mac(plain)).is_junk());
        // Off macOS, beside a young report.tmp, its content releases it once
        // its quiet period has passed (the reading binds nothing here: an
        // empty file is no AppleDouble file, and stays).
        made(folder, "report.tmp", b"", Duration::ZERO);
        made(folder, "._report.tmp", &appledouble_file(None), hours(721));
        assert!(matches!(
            judged("._report.tmp", elsewhere(plain)),
            NameVerdict::Companion(_)
        ));
        assert!(matches!(
            judged("._report.tmp", settled(plain)),
            NameVerdict::Junk(rule) if rule.key == "tmp"
        ));
    }

    /// The companion of a file on the list of reboot operations of Windows
    /// stays, whatever it holds, on every platform: it is never read
    /// (finding L1 of the hostile review of 0.4.0); not listed, the same
    /// companion goes off macOS once its quiet period has passed.
    #[test]
    fn companions_of_listed_files_are_kept_whatever_they_hold() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let folder = dir.path();
        made(folder, "a.temp", b"", Duration::ZERO);
        made(folder, "._a.temp", &appledouble_file(None), Duration::ZERO);
        made(folder, "notes.txt", b"", Duration::ZERO);
        made(
            folder,
            "._notes.txt",
            &appledouble_file(None),
            Duration::ZERO,
        );
        let listed = listing_of(folder, &["a.temp", "notes.txt"]);
        for judge in [settled(Options::new()), mac(Options::new())] {
            for name in ["._a.temp", "._notes.txt"] {
                assert!(
                    matches!(
                        classify_listed(&folder.join(name), judge, &listed),
                        Ok(NameVerdict::Companion(_))
                    ),
                    "{name}"
                );
            }
        }
        let none = Pending::none();
        let settled_now = settled(Options::new());
        assert!(
            classify_listed(&folder.join("._notes.txt"), settled_now, &none)
                .is_ok_and(NameVerdict::is_junk)
        );
        // The companion of a folder on the list, whose contents are pending
        // with it, stays too (the second hostile review of 0.4.0 found it
        // read and judged junk off macOS); not listed, it goes off macOS.
        fs::create_dir(folder.join("Staged")).expect("a folder");
        made(folder, "Staged/lib.dll", b"", Duration::ZERO);
        made(folder, "._Staged", &appledouble_file(None), Duration::ZERO);
        // Listed as the system's list is read: examined as a folder, and
        // resolved to its final path.
        let units: Vec<u16> = folder
            .join("Staged")
            .to_string_lossy()
            .encode_utf16()
            .collect();
        let staged = Pending::examined(
            &[units],
            |path| {
                let identity = crate::remove_empty::identity_at(path).expect("its identity");
                Ok((identity, fs::symlink_metadata(path)?.is_dir()))
            },
            crate::pending::canonical,
        );
        for judge in [settled(Options::new()), mac(Options::new())] {
            assert!(matches!(
                classify_listed(&folder.join("._Staged"), judge, &staged),
                Ok(NameVerdict::Companion(_))
            ));
            assert_eq!(
                classify_listed(&folder.join("Staged/lib.dll"), judge, &staged).ok(),
                Some(NameVerdict::PendingReboot)
            );
        }
        assert!(
            classify_listed(&folder.join("._Staged"), settled_now, &none)
                .is_ok_and(NameVerdict::is_junk)
        );
    }

    /// The quiet period: strictly more than ten minutes since the newest
    /// time; a time in the future, or none, is young.
    #[test]
    fn quiet_periods_are_strict() {
        let judge = elsewhere(Options::new());
        assert!(!quiet(judge, None));
        assert!(!quiet(judge, Some(judge.now + Duration::from_secs(1))));
        assert!(!quiet(judge, Some(judge.now)));
        assert!(!quiet(judge, Some(judge.now - QUIET_PERIOD)));
        assert!(quiet(
            judge,
            Some(judge.now - QUIET_PERIOD - Duration::from_secs(1))
        ));
        assert_eq!(QUIET_PERIOD, Duration::from_secs(600));
    }

    /// The readings of a companion by `classify` are bound: the first to the
    /// file examined (its identity) and itself quiet, the second to the
    /// first (its identity and newest time); a companion that is not quiet
    /// is never read.
    #[test]
    fn readings_of_companions_are_bound() {
        let placeholder = appledouble_file(Some(&appledouble::BLANK_FORK));
        let judge = elsewhere(Options::new());
        let old = Some(judge.now - hours(1));
        let examined = |device| Examined {
            newest: old,
            identity: Identity {
                device,
                inode: Some(7),
            },
        };
        let path = Path::new("d/._photo.jpg");
        // Each reading gives the identities and times that `seen` says.
        let read = |seen: Vec<(Option<u64>, Option<SystemTime>)>| {
            let calls = std::cell::Cell::new(0);
            let file = placeholder.clone();
            move |_: &Path, offset: u64, len: usize| -> io::Result<Excerpt> {
                let (device, newest) = seen[calls.get()];
                calls.set(calls.get() + 1);
                let start = usize::try_from(offset).expect("small");
                let end = (start + len).min(file.len());
                Ok(Excerpt {
                    bytes: file[start.min(end)..end].to_vec(),
                    size: file.len() as u64,
                    identity: Identity {
                        device,
                        inode: Some(7),
                    },
                    newest,
                })
            }
        };
        let same = vec![(Some(1), old), (Some(1), old)];
        assert!(content_releases(
            path,
            &examined(Some(1)),
            judge,
            read(same.clone())
        ));
        // Where the examination knows no device, the readings bind each
        // other alone.
        assert!(content_releases(path, &examined(None), judge, read(same)));
        // Another file read first, or second.
        assert!(!content_releases(
            path,
            &examined(Some(1)),
            judge,
            read(vec![(Some(2), old), (Some(2), old)])
        ));
        assert!(!content_releases(
            path,
            &examined(Some(1)),
            judge,
            read(vec![(Some(1), old), (Some(2), old)])
        ));
        // Changed between the two readings, or young at the first.
        let later = Some(judge.now - Duration::from_secs(700));
        assert!(!content_releases(
            path,
            &examined(Some(1)),
            judge,
            read(vec![(Some(1), old), (Some(1), later)])
        ));
        assert!(!content_releases(
            path,
            &examined(Some(1)),
            judge,
            read(vec![(Some(1), Some(judge.now)), (Some(1), old)])
        ));
        // Not quiet when examined: kept, though readings that would release
        // it are there to be had (it is never read).
        let young = Examined {
            newest: Some(judge.now),
            ..examined(Some(1))
        };
        assert!(!content_releases(
            path,
            &young,
            judge,
            read(vec![(Some(1), old), (Some(1), old)])
        ));
    }

    /// A describer judges the companions beside it as their own rules and
    /// ages judge them: an old `._x.tmp` whose file is gone lets it go, a
    /// young one does not; a listed companion keeps it.
    #[test]
    fn describers_judge_companions_with_their_ages() {
        let judge = mac(Options::new());
        let entry = |name: &str, modified: Option<SystemTime>, kept: bool| Neighbour {
            name: name.as_bytes().to_vec(),
            kind: FileKind::RegularFile,
            newest: modified,
            modified,
            kept,
        };
        let store = entry(".DS_Store", None, false);
        let old = Some(judge.now - hours(721));
        let young = Some(judge.now);
        let released = |companion: Neighbour| {
            describer_released(b".DS_Store", &[store.clone(), companion], judge, true)
        };
        assert!(released(entry("._x.tmp", old, false)));
        assert!(!released(entry("._x.tmp", young, false)));
        assert!(!released(entry("._gone", old, true)));
        assert!(released(entry("._gone", old, false)));
    }

    /// The names of a folder are listed once for a judgement: a name made
    /// afterwards is not seen by it, and a folder that cannot be listed
    /// holds nothing, and is asked again.
    #[test]
    fn folders_are_listed_once_for_a_judgement() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        made(dir.path(), "a", b"", Duration::ZERO);
        let stored = Stored::default();
        assert!(stored.holds(dir.path(), b"a"));
        made(dir.path(), "b", b"", Duration::ZERO);
        assert!(!stored.holds(dir.path(), b"b"));
        assert!(Stored::default().holds(dir.path(), b"b"));
        let missing = dir.path().join("missing");
        let unlisted = Stored::default();
        assert!(!unlisted.holds(&missing, b"a"));
        fs::create_dir(&missing).expect("create the folder");
        made(&missing, "a", b"", Duration::ZERO);
        assert!(unlisted.holds(&missing, b"a"));
    }

    /// An exact name outranks patterns and extensions; a matching unsafe
    /// pattern or extension outranks safe ones; a safe pattern outranks a
    /// safe extension.
    #[test]
    fn the_most_specific_rule_decides() {
        assert_eq!(
            classify_name(".DS_Store").rule().map(|rule| rule.kind),
            Some(data::RuleKind::Filename)
        );
        let verdict = classify_name("~$x.temp");
        assert!(
            matches!(verdict, NameVerdict::Unsafe(rule) if rule.key == "~$*"),
            "{verdict:?}"
        );
        assert!(matches!(classify_name("x.temp"), NameVerdict::Junk(rule) if rule.key == "temp"));
        assert_eq!(classify_name("x.py"), NameVerdict::Unlisted);
        assert_eq!(classify_name(""), NameVerdict::Unlisted);
    }

    /// An unsafe extension outranks a safe pattern, the companion pattern
    /// included: Vim swap files and SQLite logs whose names happen to start
    /// with "._" are never junk.
    #[test]
    fn unsafe_extensions_outrank_safe_patterns() {
        for (name, key) in [
            ("._config.yml.swn", "swn"),
            ("._sync_ab12.db-wal", "._sync_*.db*"),
            ("._Cargo.lock", "lock"),
        ] {
            let verdict = classify_name(name);
            assert!(
                matches!(verdict, NameVerdict::Unsafe(rule) if rule.key == key),
                "{name}: {verdict:?}"
            );
        }
    }

    /// Companion names (judged as on macOS, where companions are protected):
    /// the `AppleDouble` pattern yields to unsafe rules, and needs a real
    /// name after its prefix.
    #[test]
    fn companion_names() {
        let mac = |name: &str| classify_bytes(name.as_bytes(), Some(Platform::MacOs));
        let verdict = mac("._photo.jpg");
        assert!(
            matches!(verdict, NameVerdict::Companion(rule) if rule.key == "._*"),
            "{verdict:?}"
        );
        assert!(!verdict.is_junk());
        assert!(matches!(mac("._notes.swp"), NameVerdict::Unsafe(_)));
        for name in ["._", "._.", "._.."] {
            assert_eq!(mac(name), NameVerdict::Unlisted, "{name:?}");
            assert_eq!(classify_name(name), NameVerdict::Unlisted, "{name:?}");
        }
        let rule = verdict.rule().expect("a rule");
        assert_eq!(companion_target(rule, b"._a.b"), Some(&b"a.b"[..]));
        assert_eq!(companion_target(rule, b"x._a"), None);
    }

    /// Describers are conditional by name (on macOS, for `.DS_Store`), as
    /// files and as directories.
    #[test]
    fn describer_names() {
        for verdict in [
            classify_bytes(b".DS_Store", Some(Platform::MacOs)),
            classify_directory_name(".AppleDouble"),
            classify_directory_name("@eaDir"),
        ] {
            assert!(matches!(verdict, NameVerdict::Describer(_)), "{verdict:?}");
            assert!(!verdict.is_junk());
            assert!(verdict.rule().is_some_and(|rule| rule.describer));
        }
        assert!(!classify_bytes_with(b".DS_Store", mac(Options::new())).is_junk());
        assert!(classify_bytes_with(b".DS_Store", elsewhere(Options::new())).is_junk());
    }

    /// Directory names are decided by the folder rules alone, and the rule
    /// of an unsafe verdict is what the removal refuses a target or a
    /// folder above it by: an unsafe name in any ASCII case or an unsafe
    /// directory pattern give one, a safe or an unlisted name none.
    #[test]
    fn directory_names() {
        assert!(matches!(
            classify_directory_name(".fseventsd"),
            NameVerdict::Unsafe(_)
        ));
        assert_eq!(classify_directory_name(".DS_Store"), NameVerdict::Unlisted);
        assert_eq!(classify_name("@eaDir"), NameVerdict::Unlisted);
        for (name, key) in [
            (&b".Trashes"[..], ".Trashes"),
            (b".trash", ".Trash"),
            (b"$RECYCLE.BIN", "$RECYCLE.BIN"),
            (b"$recycle.bin", "$Recycle.Bin"),
            (b".TRASH-1000", ".Trash-1000"),
            (b".trash-1234", ".Trash-*"),
        ] {
            assert_eq!(
                unsafe_directory_rule(name).map(|rule| rule.key),
                Some(key),
                "{:?}",
                String::from_utf8_lossy(name)
            );
        }
        for name in [&b"@eaDir"[..], b"@eadir", b"Photos", b"__pycache__"] {
            assert_eq!(unsafe_directory_rule(name), None);
        }
        // A name that is not UTF-8 is judged as the bytes it is: unlisted.
        assert_eq!(
            classify_directory_bytes(b".Trash\xff", None),
            NameVerdict::Unlisted
        );
        let verdict = classify_directory_bytes(b".Trash-\xff", None);
        assert!(
            matches!(verdict, NameVerdict::Unsafe(rule) if rule.kind == data::RuleKind::DirectoryPattern),
            "{verdict:?}"
        );
    }

    /// What a companion or describer may count as beside it, with and
    /// without the unsafe option, which makes an overridable file count and
    /// never a folder, on macOS and elsewhere.
    #[test]
    fn disposable_neighbours() {
        let plain = Options::new();
        let allowing = Options::new().allow_unsafe(true);
        for judge in [
            mac(plain),
            mac(allowing),
            elsewhere(plain),
            elsewhere(allowing),
        ] {
            let file = |name: &[u8]| disposable_by_name(name, FileKind::RegularFile, None, judge);
            let folder = |name: &[u8]| disposable_by_name(name, FileKind::Directory, None, judge);
            assert!(file(b"a.temp") && file(b".DS_Store"));
            assert!(folder(b"@eaDir") && folder(b".AppleDouble"));
            assert!(!folder(b"a.temp") && !folder(b".Trashes"));
            assert!(!file(b"main.rs") && !file(b"a.tmp"));
            assert!(!disposable_by_name(
                b"a.temp",
                FileKind::Symlink,
                None,
                judge
            ));
            assert!(!folder(b"a.bak"));
            // A .tmp counts once old enough, never as a folder.
            let old = Some(hours(721));
            assert!(disposable_by_name(
                b"a.tmp",
                FileKind::RegularFile,
                old,
                judge
            ));
            assert!(!disposable_by_name(
                b"a.tmp",
                FileKind::Directory,
                old,
                judge
            ));
        }
        // A companion never counts by its name: off macOS too it is read
        // before it goes (decision 14).
        for judge in [mac(plain), elsewhere(plain)] {
            assert!(!disposable_by_name(
                b"._x",
                FileKind::RegularFile,
                None,
                judge
            ));
        }
        // An overridable file counts with the unsafe option alone.
        for judge in [mac(plain), elsewhere(plain)] {
            assert!(!disposable_by_name(
                b"a.bak",
                FileKind::RegularFile,
                None,
                judge
            ));
        }
        for judge in [mac(allowing), elsewhere(allowing)] {
            assert!(disposable_by_name(
                b"a.bak",
                FileKind::RegularFile,
                None,
                judge
            ));
        }
    }

    /// The platform rule: `.DS_Store` and `._NAME` keep their protection on
    /// macOS alone and are plain junk elsewhere, by the rule that names the
    /// platform; the folder describers are protected everywhere; nothing
    /// unsafe changes; the public classification is that of the platform it
    /// runs on.
    #[test]
    fn the_macos_metadata_is_protected_on_macos_alone() {
        // The .DS_Store: a describer on macOS, plain junk elsewhere.
        let protected = classify_bytes(b".DS_Store", Some(Platform::MacOs));
        assert!(
            matches!(protected, NameVerdict::Describer(_)),
            "{protected:?}"
        );
        let elsewhere = classify_bytes(b".DS_Store", None);
        assert!(
            matches!(elsewhere, NameVerdict::Junk(rule) if rule.protected_on == Some(Platform::MacOs)),
            "{elsewhere:?}"
        );
        #[cfg(target_os = "macos")]
        assert_eq!(classify_name(".DS_Store"), protected);
        #[cfg(not(target_os = "macos"))]
        assert_eq!(classify_name(".DS_Store"), elsewhere);
        // The ._NAME: a companion by name everywhere, read off macOS
        // (decision 14), never on macOS.
        for host in [Some(Platform::MacOs), None] {
            assert!(matches!(
                classify_bytes(b"._photo.jpg", host),
                NameVerdict::Companion(rule) if rule.fork_check.is_some()
            ));
        }
        assert!(matches!(
            classify_name("._photo.jpg"),
            NameVerdict::Companion(_)
        ));
        for name in [&b".AppleDouble"[..], b"@eaDir"] {
            for host in [Some(Platform::MacOs), None] {
                assert!(matches!(
                    classify_directory_bytes(name, host),
                    NameVerdict::Describer(rule) if rule.protected_on.is_none()
                ));
            }
        }
        // Unsafe names are unsafe everywhere, a companion's guard included.
        for host in [Some(Platform::MacOs), None] {
            assert!(matches!(
                classify_bytes(b"._notes.swn", host),
                NameVerdict::Unsafe(rule) if rule.key == "swn"
            ));
        }
        // A rule that names no platform is protected everywhere; one that
        // names macOS, there alone.
        let describer = data::find_filename(".DS_Store").expect("listed");
        let mut everywhere = *describer;
        everywhere.protected_on = None;
        assert!(protected_here(&everywhere, None));
        assert!(protected_here(&everywhere, Some(Platform::MacOs)));
        assert!(protected_here(describer, Some(Platform::MacOs)));
        assert!(!protected_here(describer, None));
        assert_eq!(Judge::here(Options::new()).host, Platform::current());
    }

    /// With the unsafe option a name counts as junk only if every unsafe
    /// rule that matches it is overridable, and is otherwise reported with
    /// the first rule that is not; an exact name decides alone. Without the
    /// option every verdict is the classification's.
    #[test]
    fn the_unsafe_option_fails_closed() {
        let allowing = Options::new().allow_unsafe(true);
        for (name, key) in [
            ("report.bak", "bak"),
            ("notes.txt~", "*.*~"),
            ("ARCHIVE.BAK", "bak"),
        ] {
            let verdict = classify_bytes_with(name.as_bytes(), mac(allowing));
            assert!(
                matches!(verdict, NameVerdict::Junk(rule) if rule.key == key && !rule.safe && rule.overridable),
                "{name}: {verdict:?}"
            );
            assert!(!is_junk_name(name, &Options::new()), "{name}");
            assert!(is_junk_name(name, &allowing), "{name}");
            // The classification itself is unchanged, and its rule says it
            // is overridable.
            assert!(
                matches!(classify_name(name), NameVerdict::Unsafe(rule) if rule.overridable),
                "{name}"
            );
        }
        for (name, key) in [
            (".#notes.bak", ".#*"),
            ("~$report.bak", "~$*"),
            (".#notes.txt~", ".#*"),
            ("report.tmp", "tmp"),
            (".VolumeIcon.icns", ".VolumeIcon.icns"),
            // *.swp is not overridable (SOLIDWORKS macros), and refuses the
            // Vim swap of a named file that the overridable .*.swp matches.
            (".notes.swp", "*.swp"),
            ("._x.swp", "*.swp"),
        ] {
            let verdict = classify_bytes_with(name.as_bytes(), mac(allowing));
            assert!(
                matches!(verdict, NameVerdict::Unsafe(rule) if rule.key == key && !rule.overridable),
                "{name}: {verdict:?}"
            );
            assert!(!is_junk_name(name, &allowing), "{name}");
        }
        // Everything else is as the classification has it, with or without
        // the option: junk, companions, describers and unlisted names.
        for name in ["x.temp", "._photo.jpg", ".DS_Store", "main.rs", ""] {
            for host in [Some(Platform::MacOs), None] {
                assert_eq!(
                    classify_bytes_with(
                        name.as_bytes(),
                        Judge {
                            options: allowing,
                            host,
                            now: SystemTime::now(),
                            age_by: AgeBy::Modified,
                        }
                    ),
                    classify_bytes(name.as_bytes(), host),
                    "{name}"
                );
            }
        }
        // The option recursive means nothing to a name.
        let recursive = allowing.recursive(true);
        assert!(is_junk_name("report.bak", &recursive));
        assert!(!is_junk_name("report.bak", &Options::new().recursive(true)));
    }

    /// A rule built by hand: a pattern of the category `backup`, safe and
    /// overridable or not, with the ages after which it lets a file go.
    fn rule(key: &'static str, safe: bool, overridable: bool, ages: [Option<u64>; 2]) -> Rule {
        Rule {
            kind: data::RuleKind::Pattern,
            key,
            category: data::Category::Backup,
            safe,
            companion: false,
            describer: false,
            overridable,
            protected_on: None,
            junk_after_hours: ages[0],
            overridable_after_hours: ages[1],
            fork_check: None,
            note: None,
        }
    }

    /// Of the rules that match a name, the first unsafe one that does not
    /// let the file go refuses it, the patterns before the extension; an
    /// exact name decides alone, refusing only when it is unsafe and does
    /// not let it go; nothing refuses where every unsafe rule lets it go.
    #[test]
    fn refusing_rules_are_found_among_the_matches() {
        let open = rule("open", false, true, [None; 2]);
        let shut = rule("shut", false, false, [None; 2]);
        let later = rule("later", false, false, [None; 2]);
        let safe = rule("safe", true, false, [None; 2]);
        let overridable = |rule: &Rule| rule.overridable;
        assert_eq!(
            refusing_among(None, [&open, &safe], Some(&open), overridable),
            None
        );
        assert_eq!(
            refusing_among(None, [&open, &shut, &later], Some(&open), overridable),
            Some(&shut)
        );
        assert_eq!(
            refusing_among(None, [&open], Some(&shut), overridable),
            Some(&shut)
        );
        assert_eq!(refusing_among(None, [], None, overridable), None);
        // The exact name alone: letting the file go, it lets the name go
        // whatever else would match; not, it refuses; safe, it refuses
        // nothing.
        assert_eq!(
            refusing_among(Some(&open), [&shut], Some(&shut), overridable),
            None
        );
        assert_eq!(
            refusing_among(Some(&shut), [&open], None, overridable),
            Some(&shut)
        );
        assert_eq!(
            refusing_among(Some(&safe), [&shut], Some(&shut), overridable),
            None
        );
    }

    /// A rule lets a file go with the unsafe option if it is overridable or
    /// the file is older than its `overridable-after-hours`, and without it
    /// if the file is older than its `junk-after-hours`; a file of unknown
    /// age, or of no age at all, is never old enough; the fail-closed rule
    /// holds across rules, each by its own condition.
    #[test]
    fn rules_let_files_go_by_their_age() {
        let plain = mac(Options::new());
        let allowing = mac(Options::new().allow_unsafe(true));
        let aged = rule("aged", false, false, [Some(720), Some(48)]);
        let open = rule("open", false, true, [None; 2]);
        let shut = rule("shut", false, false, [None; 2]);
        for (age, without, with) in [
            (None, false, false),
            (Some(hours(1)), false, false),
            (Some(hours(48)), false, false),
            (Some(hours(49)), false, true),
            (Some(hours(720)), false, true),
            (Some(hours(721)), true, true),
        ] {
            assert_eq!(lets_go(&aged, plain, age), without, "{age:?}");
            assert_eq!(lets_go(&aged, allowing, age), with, "{age:?}");
        }
        assert!(!lets_go(&open, plain, Some(hours(10_000))));
        assert!(lets_go(&open, allowing, None));
        assert!(!lets_go(&shut, allowing, Some(hours(10_000))));
        // Each rule by its own condition: an old file that an overridable
        // rule matches too goes only with the option; one that a rule that
        // never lets go matches never goes.
        let old = Some(hours(721));
        let lets = |judge: Judge| move |rule: &Rule| lets_go(rule, judge, old);
        assert_eq!(
            refusing_among(None, [&open], Some(&aged), lets(plain)),
            Some(&open)
        );
        assert_eq!(
            refusing_among(None, [&open], Some(&aged), lets(allowing)),
            None
        );
        assert_eq!(
            refusing_among(None, [&shut], Some(&aged), lets(allowing)),
            Some(&shut)
        );
    }

    /// A file on the list of reboot operations of Windows is found there by
    /// its identity, or by its final path; not where the list is empty, nor
    /// where neither matches.
    #[test]
    fn files_on_the_reboot_list_are_found() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let file = dir.path().join("nsa1.tmp");
        fs::write(&file, b"").expect("create a file");
        let identity = crate::remove_empty::identity_at(&file).expect("its identity");
        let marker = [vec![u16::from(b'x')]];
        let by_identity = Pending::of(&marker, |_| Some(identity));
        assert!(held_for_restart(&by_identity, &file));
        let canonical: Vec<u16> = fs::canonicalize(&file)
            .expect("its final path")
            .to_string_lossy()
            .encode_utf16()
            .collect();
        let by_path = Pending::of(&[canonical], |_| None);
        assert!(held_for_restart(&by_path, &file));
        let elsewhere_listed = Pending::of(&marker, |_| None);
        assert!(!held_for_restart(&elsewhere_listed, &file));
        assert!(!held_for_restart(&Pending::none(), &file));
        // A file of which neither the identity nor the final path can be
        // had cannot be told from a listed one: taken to be listed (it fails
        // closed).
        assert!(held_for_restart(&by_identity, &dir.path().join("missing")));
        // The reading of a companion by path: a path without a name is
        // refused; a bare name is looked for in the current folder.
        assert!(read_file(Path::new("/"), 0, 4).is_err());
        assert!(read_file(Path::new("no-such-file.jetsam"), 0, 4).is_err());
    }

    /// The list of reboot operations that names the files `names` of the
    /// folder `dir`, as the system would (by their paths), each examined and
    /// resolved as `crate::pending::prepare` does.
    fn listing_of(dir: &Path, names: &[&str]) -> Pending {
        let paths: Vec<Vec<u16>> = names
            .iter()
            .map(|name| dir.join(name).to_string_lossy().encode_utf16().collect())
            .collect();
        Pending::resolved(
            &paths,
            crate::remove_empty::identity_at,
            crate::pending::canonical,
        )
    }

    /// A file on the list of reboot operations is
    /// [`NameVerdict::PendingReboot`], whatever its name or its age gives
    /// (the owner's decision 15, as amended): an old `.tmp`, a name that no
    /// rule matches, an unsafe name even with the unsafe option. The
    /// companion of a listed junk file stays a companion, and a describer
    /// beside one stays; not listed, the same files are judged by their
    /// names, on every platform.
    #[test]
    fn listed_files_are_pending_a_restart() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let folder = dir.path();
        fs::create_dir(folder.join("d")).expect("create a folder");
        for name in [
            "report.tmp",
            "notes.txt",
            "report.bak",
            "a.temp",
            "._a.temp",
            "d/.DS_Store",
            "d/b.temp",
        ] {
            fs::write(folder.join(name), b"").expect("create a file");
        }
        // Judged long after the files were made, so that the .tmp is old.
        let later = |options| Judge {
            now: SystemTime::now() + hours(2_000),
            ..mac(options)
        };
        let plain = later(Options::new());
        let allowing = later(Options::new().allow_unsafe(true));
        let none = Pending::none();
        let judged = |name: &str, judge: Judge, pending: &Pending| {
            classify_listed(&folder.join(name), judge, pending).expect("a regular file")
        };
        // Not listed: the names decide.
        assert!(judged("report.tmp", plain, &none).is_junk());
        assert_eq!(judged("notes.txt", plain, &none), NameVerdict::Unlisted);
        assert!(matches!(
            judged("report.bak", plain, &none),
            NameVerdict::Unsafe(_)
        ));
        assert!(judged("report.bak", allowing, &none).is_junk());
        assert!(judged("._a.temp", plain, &none).is_junk());
        assert!(judged("d/.DS_Store", plain, &none).is_junk());
        // Listed: pending a restart, whatever the name, the age or the
        // options give.
        let listed = listing_of(folder, &["report.tmp", "notes.txt", "report.bak", "a.temp"]);
        for name in ["report.tmp", "notes.txt", "report.bak", "a.temp"] {
            for judge in [plain, allowing, elsewhere(Options::new())] {
                assert_eq!(
                    judged(name, judge, &listed),
                    NameVerdict::PendingReboot,
                    "{name}"
                );
            }
        }
        // The companion of a listed junk file stays: its file does.
        assert!(matches!(
            judged("._a.temp", plain, &listed),
            NameVerdict::Companion(_)
        ));
        // A describer beside a listed junk file stays: it describes it.
        let beside = listing_of(&folder.join("d"), &["b.temp"]);
        assert!(matches!(
            judged("d/.DS_Store", plain, &beside),
            NameVerdict::Describer(_)
        ));
        assert_eq!(
            judged("d/b.temp", plain, &beside),
            NameVerdict::PendingReboot
        );
        // A folder is not judged by the list: it is no regular file.
        assert!(matches!(
            classify_listed(&folder.join("d"), plain, &beside),
            Err(JetsamError::NotAFile { .. })
        ));
    }

    /// The verdict of a listed file is never junk and has no rule, and each
    /// verdict refuses a removal for its own reason, or does not.
    #[test]
    fn verdicts_refuse_removals_for_their_reasons() {
        assert!(!NameVerdict::PendingReboot.is_junk());
        assert_eq!(NameVerdict::PendingReboot.rule(), None);
        assert_eq!(
            NameVerdict::PendingReboot.refusal(),
            Some(NonJunkReason::PendingReboot)
        );
        assert_eq!(
            NameVerdict::Unlisted.refusal(),
            Some(NonJunkReason::Unlisted)
        );
        let unsafe_rule = classify_name("Cargo.lock")
            .rule()
            .expect("Cargo.lock is unsafe");
        assert_eq!(
            NameVerdict::Unsafe(unsafe_rule).refusal(),
            Some(NonJunkReason::Unsafe(unsafe_rule))
        );
        for verdict in [
            classify_name("a.temp"),
            classify_name("._a.temp"),
            classify_bytes(b".DS_Store", Some(Platform::MacOs)),
        ] {
            assert!(verdict.rule().is_some());
            assert_eq!(verdict.refusal(), None, "{verdict:?}");
        }
    }

    /// Where the list of reboot operations cannot be read, the unsafe option
    /// is suspended: overridable names, and a `.tmp` old enough for the
    /// option alone, are not junk; a removal is refused for that reason
    /// where the option would have let the file go, and for the rule's own
    /// where it would not have; the lifted judgement is the same but for
    /// the option, and lifts nothing from a judgement that suspends
    /// nothing.
    #[test]
    fn the_unsafe_option_is_suspended_while_the_list_cannot_be_read() {
        let allowing = mac(Options::new().allow_unsafe(true));
        let suspended = allowing.reckoning(AgeBy::Newest);
        assert!(allowing.allows_unsafe() && !allowing.unsafe_suspended());
        assert!(!suspended.allows_unsafe() && suspended.unsafe_suspended());
        let plain = mac(Options::new()).reckoning(AgeBy::Newest);
        assert!(!plain.allows_unsafe() && !plain.unsafe_suspended());
        assert_eq!(suspended.lifted().age_by, AgeBy::NewestLifted);
        assert!(suspended.lifted().allows_unsafe());
        assert_eq!(allowing.lifted(), allowing);
        assert_eq!(
            suspended.lifted().age_of(None, Some(suspended.now)),
            Some(hours(0))
        );
        // An overridable backup.
        let bak = classify_aged(b"notes.bak", allowing, None);
        assert!(bak.is_junk());
        let refused = classify_aged(b"notes.bak", suspended, None);
        let rule = refused.rule().expect("an unsafe rule");
        assert!(matches!(refused, NameVerdict::Unsafe(_)), "{refused:?}");
        assert_eq!(
            refused.refusal_for(b"notes.bak", suspended, None),
            Some(NonJunkReason::UnsafeSuspended(rule))
        );
        // A .tmp old enough for the option (3 days), not without it.
        let three_days = Some(hours(72));
        assert!(classify_aged(b"a.tmp", allowing, three_days).is_junk());
        let tmp = classify_aged(b"a.tmp", suspended, three_days);
        assert!(matches!(
            tmp.refusal_for(b"a.tmp", suspended, three_days),
            Some(NonJunkReason::UnsafeSuspended(rule)) if rule.key == "tmp"
        ));
        // Too young even for the option: refused for its own rule.
        let young = Some(hours(1));
        let fresh = classify_aged(b"a.tmp", suspended, young);
        assert!(matches!(
            fresh.refusal_for(b"a.tmp", suspended, young),
            Some(NonJunkReason::Unsafe(rule)) if rule.key == "tmp"
        ));
        // Not overridable at all: its own rule.
        let lock = classify_aged(b"Cargo.lock", suspended, None);
        assert!(matches!(
            lock.refusal_for(b"Cargo.lock", suspended, None),
            Some(NonJunkReason::Unsafe(_))
        ));
        // Without the option, nothing was suspended: the rule's own reason.
        let unasked = classify_aged(b"notes.bak", plain, None);
        assert!(matches!(
            unasked.refusal_for(b"notes.bak", plain, None),
            Some(NonJunkReason::Unsafe(_))
        ));
        assert_eq!(
            classify_aged(b"a.temp", suspended, None).refusal_for(b"a.temp", suspended, None),
            None
        );
    }

    /// A file's age is that of its last modification (the owner's decision
    /// 15), but where the list of reboot operations of Windows cannot be
    /// read, when the newest of its times decides; a time in the future,
    /// or none, is young.
    #[test]
    fn ages_are_reckoned_from_the_last_modification() {
        // Decision 15: the modification time alone, unless the list of
        // reboot operations of Windows could not be read, when the newest
        // of the times decides (it fails closed), never the other way.
        let judge = mac(Options::new());
        let old = judge.now - hours(1_000);
        assert_eq!(judge.age_of(Some(old), Some(judge.now)), Some(hours(1_000)));
        let fallen_back = judge.reckoning(AgeBy::Newest);
        assert_eq!(
            fallen_back.age_of(Some(old), Some(judge.now)),
            Some(hours(0))
        );
        assert_eq!(fallen_back.reckoning(AgeBy::Modified).age_by, AgeBy::Newest);
        assert_eq!(judge.reckoning(AgeBy::Modified), judge);
        // A modification in the future is young; none known, too.
        assert_eq!(judge.age_of(Some(judge.now + hours(1)), None), None);
        assert_eq!(judge.age_of(None, Some(old)), None);
    }

    /// A file last modified long ago is old, though it was created and
    /// changed just now (a copy keeps the modification time): judged on
    /// disk, its age is that of its modification alone.
    #[test]
    fn copies_keep_their_age() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let copy = dir.path().join("report.tmp");
        let file = fs::File::create(&copy).expect("create a file");
        file.set_modified(SystemTime::now() - hours(721))
            .expect("set its modification time");
        drop(file);
        let judge = Judge::here(Options::new());
        assert!(classify_with(&copy, judge).expect("classified").is_junk());
        assert!(
            !classify_with(&copy, judge.reckoning(AgeBy::Newest))
                .expect("classified")
                .is_junk()
        );
    }

    /// A .tmp file is unsafe by its name alone, and junk once it is old
    /// enough: 720 hours without the unsafe option, 48 with it; an Office
    /// owner file of the same extension never; whether the verdict rested
    /// on the age is told apart.
    #[test]
    fn tmp_files_are_judged_by_their_age() {
        let plain = mac(Options::new());
        let allowing = mac(Options::new().allow_unsafe(true));
        let name = b"setup.TMP";
        assert!(matches!(
            classify_bytes_with(name, allowing),
            NameVerdict::Unsafe(rule) if rule.key == "tmp"
        ));
        for (age, without, with) in [
            (None, false, false),
            (Some(hours(47)), false, false),
            (Some(hours(49)), false, true),
            (Some(hours(721)), true, true),
        ] {
            assert_eq!(
                classify_aged(name, plain, age).is_junk(),
                without,
                "{age:?}"
            );
            assert_eq!(
                classify_aged(name, allowing, age).is_junk(),
                with,
                "{age:?}"
            );
            assert_eq!(junk_by_age(name, plain, age), without, "{age:?}");
        }
        assert!(matches!(
            classify_aged(name, plain, Some(hours(721))),
            NameVerdict::Junk(rule) if rule.key == "tmp" && !rule.safe
        ));
        // The Office owner file ~$*, not overridable and of no age, refuses
        // an old ~$x.tmp, with the option too.
        assert!(matches!(
            classify_aged(b"~$x.tmp", allowing, Some(hours(10_000))),
            NameVerdict::Unsafe(rule) if rule.key == "~$*"
        ));
        // A name that is junk without an age does not rest on it.
        assert!(!junk_by_age(b"a.temp", plain, Some(hours(721))));
        assert!(!junk_by_age(b"a.bak", allowing, Some(hours(721))));
        assert_eq!(plain.age_of(None, None), None);
    }

    /// Verdicts report their rule and whether they are junk.
    #[test]
    fn verdicts_report_their_rule() {
        let junk = classify_name("a.temp");
        assert!(junk.is_junk());
        assert_eq!(junk.rule().map(|rule| rule.key), Some("temp"));
        let not_junk = classify_name("Cargo.lock");
        assert!(!not_junk.is_junk());
        assert_eq!(not_junk.rule().map(|rule| rule.key), Some("lock"));
        assert!(!NameVerdict::Unlisted.is_junk());
        assert_eq!(NameVerdict::Unlisted.rule(), None);
        let plain = Options::new();
        assert!(is_junk_name("x.TEMP", &plain));
        assert!(!is_junk_name("x.lock", &plain));
        assert!(!classify_bytes_with(b"._x", mac(plain)).is_junk());
        assert!(!is_junk_name("x.tmp", &plain));
    }

    /// The name a companion accompanies is what follows its prefix, taken
    /// out of the stored name itself: a name that is no valid text (an
    /// unpaired surrogate on Windows, bytes that are not UTF-8 on Unix)
    /// survives whole; nothing, `.` and `..` name nothing, and neither does
    /// a name without the prefix. `companion_target` decides the same on the
    /// encoded bytes.
    #[test]
    fn accompanied_names_are_cut_from_the_stored_name() {
        let rule = data::patterns()
            .iter()
            .find(|rule| rule.companion)
            .expect("a companion rule");
        assert_eq!(
            accompanied_name(rule, OsStr::new("._photo.jpg")),
            Some(OsString::from("photo.jpg"))
        );
        for nothing in ["._", "._.", "._..", "photo.jpg", "x._photo.jpg"] {
            assert_eq!(
                accompanied_name(rule, OsStr::new(nothing)),
                None,
                "{nothing:?}"
            );
            assert!(
                companion_target(rule, nothing.as_bytes()).is_none(),
                "{nothing:?}"
            );
        }
        // A name that is no valid text, as each platform stores one.
        #[cfg(windows)]
        let (companion, accompanied) = {
            use std::os::windows::ffi::OsStringExt;
            (
                OsString::from_wide(&[0x2E, 0x5F, 0xD800, 0x78]),
                OsString::from_wide(&[0xD800, 0x78]),
            )
        };
        #[cfg(unix)]
        let (companion, accompanied) = {
            use std::os::unix::ffi::OsStringExt;
            (
                OsString::from_vec(b"._\xFFx".to_vec()),
                OsString::from_vec(b"\xFFx".to_vec()),
            )
        };
        assert_eq!(
            accompanied_name(rule, &companion),
            Some(accompanied.clone())
        );
        assert_eq!(
            companion_target(rule, companion.as_encoded_bytes()),
            Some(accompanied.as_encoded_bytes())
        );
    }

    /// A listing gives up on an entry it cannot read, skips one that has
    /// gone, and fails as a whole if the listing itself fails.
    #[test]
    fn listings_fail_closed() {
        /// The times of an entry, from its metadata alone.
        fn std_times(
            _: &OsStr,
            metadata: &fs::Metadata,
        ) -> (Option<SystemTime>, Option<SystemTime>) {
            age::of_status(metadata)
        }
        let gone = (
            OsString::from("gone"),
            Err(io::Error::from(io::ErrorKind::NotFound)),
        );
        assert_eq!(
            collect_listing([Ok(gone)].into_iter(), |_| false, std_times),
            Some(Vec::new())
        );
        let unreadable = (
            OsString::from("x"),
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        );
        assert_eq!(
            collect_listing([Ok(unreadable)].into_iter(), |_| false, std_times),
            None
        );
        let failed: io::Result<(OsString, io::Result<fs::Metadata>)> =
            Err(io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(
            collect_listing([failed].into_iter(), |_| false, std_times),
            None
        );
        let metadata = fs::symlink_metadata(".");
        let newest = metadata.as_ref().ok().and_then(age::of_metadata);
        let modified = metadata
            .as_ref()
            .ok()
            .and_then(|found| found.modified().ok());
        let here = (OsString::from("here"), metadata);
        assert_eq!(
            collect_listing([Ok(here)].into_iter(), |_| false, std_times),
            Some(vec![Neighbour {
                name: b"here".to_vec(),
                kind: FileKind::Directory,
                newest,
                modified,
                kept: false
            }])
        );
    }

    /// The kinds of Windows objects are decided in order: a link before
    /// anything else, any other reparse point before what it claims to be,
    /// then a directory, then a file; what is neither is something else.
    #[test]
    fn windows_kinds_are_decided_in_order() {
        const REPARSE: u32 = 0x0000_0400;
        const DIRECTORY: u32 = 0x0000_0010;
        const ARCHIVE: u32 = 0x0000_0020;
        let cases = [
            ((true, REPARSE | DIRECTORY, true, false), FileKind::Symlink),
            ((true, REPARSE | ARCHIVE, false, true), FileKind::Symlink),
            (
                (false, REPARSE | DIRECTORY, true, false),
                FileKind::ReparsePoint,
            ),
            (
                (false, REPARSE | ARCHIVE, false, true),
                FileKind::ReparsePoint,
            ),
            ((false, DIRECTORY, true, false), FileKind::Directory),
            ((false, ARCHIVE, false, true), FileKind::RegularFile),
            ((false, 0, false, false), FileKind::Other),
        ];
        for ((symlink, attributes, directory, file), kind) in cases {
            assert_eq!(
                windows_kind(symlink, attributes, directory, file),
                kind,
                "{symlink} {attributes:#x} {directory} {file}"
            );
        }
    }

    /// Only a junk file, or a junk or describer folder, lets its companion
    /// go; a link, a reparse point or a special file never does.
    #[test]
    fn only_junk_targets_release_companions() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let junk = guard.path().join("a.temp");
        let kept = guard.path().join("notes.txt");
        let backup = guard.path().join("notes.bak");
        fs::write(&junk, b"").expect("create a junk file");
        fs::write(&kept, b"").expect("create a file");
        fs::write(&backup, b"").expect("create a backup");
        let plain = Options::new();
        assert!(accompanied_disposable(
            &junk,
            b"a.temp",
            FileKind::RegularFile,
            mac(plain),
            &Pending::none(),
            &Stored::default()
        ));
        assert!(!accompanied_disposable(
            &kept,
            b"notes.txt",
            FileKind::RegularFile,
            mac(plain),
            &Pending::none(),
            &Stored::default()
        ));
        // An overridable file lets its companion go with the option alone.
        assert!(!accompanied_disposable(
            &backup,
            b"notes.bak",
            FileKind::RegularFile,
            mac(plain),
            &Pending::none(),
            &Stored::default()
        ));
        assert!(accompanied_disposable(
            &backup,
            b"notes.bak",
            FileKind::RegularFile,
            mac(plain.allow_unsafe(true)),
            &Pending::none(),
            &Stored::default()
        ));
        let folder = Path::new("d/__pycache__");
        assert!(accompanied_disposable(
            folder,
            b"__pycache__",
            FileKind::Directory,
            mac(plain),
            &Pending::none(),
            &Stored::default()
        ));
        let photos = Path::new("d/Photos");
        assert!(!accompanied_disposable(
            photos,
            b"Photos",
            FileKind::Directory,
            mac(plain),
            &Pending::none(),
            &Stored::default()
        ));
        for kind in [
            FileKind::Symlink,
            FileKind::ReparsePoint,
            FileKind::Fifo,
            FileKind::Socket,
            FileKind::CharDevice,
            FileKind::BlockDevice,
            FileKind::Other,
        ] {
            assert!(
                !accompanied_disposable(
                    &junk,
                    b"a.temp",
                    kind,
                    mac(plain),
                    &Pending::none(),
                    &Stored::default()
                ),
                "{kind:?}"
            );
        }
    }

    /// A describer is kept when its folder cannot be listed, on every
    /// platform (the test below stages it with POSIX permissions).
    #[test]
    fn describers_are_kept_when_listings_fail() {
        let rule = classify_name(".DS_Store").rule().expect("a describer rule");
        assert!(rule.describer);
        let verdict =
            resolve_describer_with(Path::new("d/.DS_Store"), rule, mac(Options::new()), |_| {
                None
            });
        assert_eq!(verdict, NameVerdict::Describer(rule));
    }

    /// A file whose stored name cannot be known is kept, whatever the name
    /// it was reached by; a name that is known is judged as usual.
    #[test]
    fn files_of_unknowable_names_are_kept() {
        let path = Path::new("d/a.temp");
        let plain = Options::new();
        let examined = Examined {
            newest: None,
            identity: Identity::UNKNOWN,
        };
        let judged = Judged {
            judge: mac(plain),
            age: None,
            examined: &examined,
        };
        assert_eq!(
            classify_stored(path, None, judged, &Pending::none(), &Stored::default()),
            NameVerdict::Unlisted
        );
        assert!(
            classify_stored(
                path,
                Some(OsStr::new("a.temp")),
                judged,
                &Pending::none(),
                &Stored::default()
            )
            .is_junk()
        );
    }

    /// A companion whose file a look finds under the companion's own
    /// spelling, while its folder stores it under another (as a volume that
    /// ignores case finds `@eaDir` stored as `@EaDir`), is judged by the
    /// stored name and kept, though the name looked for is a describer
    /// folder's, which would let it go: staged with a look that finds the
    /// folder, on every volume, beside a folder that stores it so, and
    /// beside one that stores it under the very spelling looked for.
    #[test]
    fn companions_are_judged_by_the_stored_name_on_every_volume() {
        let rule = classify_name("._@eaDir").rule().expect("a companion rule");
        assert!(rule.companion);
        for (stored, verdict) in [
            ("@EaDir", NameVerdict::Companion(rule)),
            ("@eaDir", NameVerdict::Junk(rule)),
        ] {
            let dir = tempfile::tempdir().expect("a temporary directory");
            let folder = dir.path().join(stored);
            fs::create_dir(&folder).expect("create a folder");
            let companion = dir.path().join("._@eaDir");
            fs::write(&companion, b"").expect("create a companion");
            // Whatever the volume, the look finds the folder.
            let found = resolve_companion_with(
                &companion,
                rule,
                Beside {
                    judge: mac(Options::new()),
                    pending: &Pending::none(),
                    own: &unknown(),
                    stored: &Stored::default(),
                },
                |_| fs::symlink_metadata(&folder),
            );
            assert_eq!(found, verdict, "stored as {stored}");
        }
    }

    /// A companion whose file is there but cannot be examined is kept.
    #[test]
    fn companions_of_unreadable_files_are_kept() {
        let rule = classify_name("._photo.jpg")
            .rule()
            .expect("a companion rule");
        assert!(rule.companion);
        let verdict = resolve_companion_with(
            Path::new("d/._photo.jpg"),
            rule,
            Beside {
                judge: mac(Options::new()),
                pending: &Pending::none(),
                own: &unknown(),
                stored: &Stored::default(),
            },
            |_| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        );
        assert_eq!(verdict, NameVerdict::Companion(rule));
    }

    /// A describer whose folder can be searched but not listed is kept:
    /// nothing can be known about what it describes.
    #[cfg(unix)]
    #[test]
    fn describers_of_unlistable_folders_are_kept() {
        use std::os::unix::fs::PermissionsExt;
        // The superuser lists every folder, and so finds the describer alone
        // in it: junk. Anyone else cannot list it, and keeps the describer.
        let kept = !rustix::process::geteuid().is_root();
        let dir = tempfile::tempdir().expect("a temporary directory");
        let folder = dir.path().join("f");
        fs::create_dir(&folder).expect("create a folder");
        let store = folder.join(".DS_Store");
        fs::write(&store, b"").expect("create a describer");
        // Search but not read: the describer can be examined, its folder not
        // listed. The permission is restored before any assertion can fail.
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o111)).expect("chmod 111");
        let verdict = classify_with(&store, mac(Options::new()));
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        assert_eq!(
            matches!(verdict, Ok(NameVerdict::Describer(_))),
            kept,
            "{verdict:?}"
        );
    }

    /// An `AppleDouble` file of one entry: Finder information alone, or a
    /// resource fork holding `fork`.
    fn appledouble_file(fork: Option<&[u8]>) -> Vec<u8> {
        let (id, content): (u32, &[u8]) = match fork {
            Some(fork) => (2, fork),
            None => (9, &[0; 32]),
        };
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x0005_1607_u32.to_be_bytes());
        bytes.extend_from_slice(&0x0002_0000_u32.to_be_bytes());
        bytes.extend_from_slice(b"Mac OS X        ");
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&id.to_be_bytes());
        bytes.extend_from_slice(&38_u32.to_be_bytes());
        bytes.extend_from_slice(&u32::try_from(content.len()).expect("small").to_be_bytes());
        bytes.extend_from_slice(content);
        bytes
    }

    /// Off macOS a `._NAME` beside a file that stays is junk only if it is
    /// read with certainty and holds no resource fork with content (the
    /// owner's decision 14): none, an empty one, or the placeholder that
    /// macOS writes; a real fork, anything that is not `AppleDouble`, or a
    /// file that cannot be read keep it. On macOS it is never read; by name
    /// alone it is a companion everywhere; orphaned, it is junk everywhere.
    #[test]
    fn companions_are_read_off_macos() {
        let placeholder = appledouble_file(Some(&appledouble::BLANK_FORK));
        let mut nearly = placeholder.clone();
        let last = nearly.len() - 1;
        nearly[last] ^= 1;
        let dir = tempfile::tempdir().expect("a temporary directory");
        fs::write(dir.path().join("photo.jpg"), b"").expect("create the file");
        let companion = dir.path().join("._photo.jpg");
        for (content, junk) in [
            (appledouble_file(None), true),
            (appledouble_file(Some(b"")), true),
            (placeholder, true),
            (nearly, false),
            (appledouble_file(Some(b"a real resource fork")), false),
            (b"not AppleDouble".to_vec(), false),
        ] {
            fs::write(&companion, &content).expect("write the companion");
            // Within its quiet period it stays, whatever it holds.
            let young = classify_with(&companion, elsewhere(Options::new())).expect("classified");
            assert!(matches!(young, NameVerdict::Companion(_)), "{young:?}");
            let off = classify_with(&companion, settled(Options::new())).expect("classified");
            assert_eq!(off.is_junk(), junk, "{content:?}");
            assert!(!off.is_junk() || matches!(off, NameVerdict::Junk(rule) if rule.key == "._*"));
            let on = classify_with(&companion, mac(Options::new())).expect("classified");
            assert!(matches!(on, NameVerdict::Companion(_)), "{on:?}");
        }
        // By name alone, a companion everywhere.
        for host in [Some(Platform::MacOs), None] {
            assert!(matches!(
                classify_bytes(b"._photo.jpg", host),
                NameVerdict::Companion(rule) if fork_checked(rule, host) == host.is_none()
            ));
        }
        // Orphaned: junk everywhere, never read.
        fs::write(&companion, b"anything").expect("write the companion");
        fs::remove_file(dir.path().join("photo.jpg")).expect("remove the file");
        for judge in [mac(Options::new()), elsewhere(Options::new())] {
            assert!(
                classify_with(&companion, judge)
                    .expect("classified")
                    .is_junk()
            );
        }
    }

    /// A companion that cannot be read is kept off macOS.
    #[cfg(unix)]
    #[test]
    fn unreadable_companions_are_kept() {
        use std::os::unix::fs::PermissionsExt;
        // The superuser reads every file, and so finds it empty of forks.
        let kept = !rustix::process::geteuid().is_root();
        let dir = tempfile::tempdir().expect("a temporary directory");
        fs::write(dir.path().join("photo.jpg"), b"").expect("create the file");
        let companion = dir.path().join("._photo.jpg");
        fs::write(&companion, appledouble_file(None)).expect("write the companion");
        fs::set_permissions(&companion, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        let verdict = classify_with(&companion, elsewhere(Options::new()));
        fs::set_permissions(&companion, fs::Permissions::from_mode(0o644)).expect("chmod 644");
        assert_eq!(
            matches!(verdict, Ok(NameVerdict::Companion(_))),
            kept,
            "{verdict:?}"
        );
    }

    /// The reading of a fork: the head, then the placeholder's bytes; a
    /// size that changes in between, or a failure of either read, is not
    /// certain; a file that is no regular file is refused by the path
    /// reader.
    #[test]
    fn forks_are_read_with_certainty() {
        let placeholder = appledouble_file(Some(&appledouble::BLANK_FORK));
        let size = placeholder.len() as u64;
        let read = |shrink: bool| {
            let file = placeholder.clone();
            move |offset: u64, len: usize| -> io::Result<(Vec<u8>, u64)> {
                let start = usize::try_from(offset).expect("small");
                let end = (start + len).min(file.len());
                let reported = if shrink && offset > 0 { size - 1 } else { size };
                Ok((file[start.min(end)..end].to_vec(), reported))
            }
        };
        assert!(fork_is_empty(read(false)).expect("read"));
        assert!(!fork_is_empty(read(true)).expect("read"));
        let failing = |_: u64, _: usize| -> io::Result<(Vec<u8>, u64)> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        };
        assert!(fork_is_empty(failing).is_err());
        let mut calls = 0;
        let second_fails = |offset: u64, len: usize| -> io::Result<(Vec<u8>, u64)> {
            calls += 1;
            if calls > 1 {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            read(false)(offset, len)
        };
        assert!(fork_is_empty(second_fails).is_err());
        let dir = tempfile::tempdir().expect("a temporary directory");
        assert!(read_file(dir.path(), 0, 4).is_err(), "a folder is refused");
    }

    /// A bare name lives in the current directory.
    #[test]
    fn folders_of_paths() {
        assert_eq!(folder_of(Path::new("a/b")), Path::new("a"));
        assert_eq!(folder_of(Path::new("b")), Path::new("."));
        assert_eq!(folder_of(Path::new("/b")), Path::new("/"));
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

    /// With the unsafe option, a file that only overridable unsafe rules match
    /// is junk, and counts as junk beside a describer; a name that a rule that
    /// is not overridable also matches is not; the classification itself is
    /// unchanged, and says that its rule is overridable; `recursive` means
    /// nothing to a file. Through the public functions, the list of reboot
    /// operations empty, as every test of the crate sees it (see
    /// `crate::pending::read_here`): an integration test, which reads the
    /// machine's own, could not assert it on a machine whose list Windows
    /// cannot read, where the option is suspended.
    #[test]
    fn the_unsafe_option_judges_overridable_files_as_junk() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let mac = cfg!(target_os = "macos");
        let touch = |name: &str| {
            let path = dir.path().join(name);
            fs::write(&path, b"").expect("create a test file");
            path
        };
        let plain = Options::new();
        let allowing = Options::new().allow_unsafe(true);
        let backup = touch("report.bak");
        assert!(!is_junk_file(&backup, &plain));
        assert!(is_junk_file(&backup, &allowing));
        assert!(is_junk_file(&backup, &allowing.recursive(true)));
        assert!(!is_junk_file(&backup, &plain.recursive(true)));
        assert!(matches!(
            classify(&backup),
            Ok(NameVerdict::Unsafe(rule)) if rule.key == "bak" && rule.overridable
        ));
        // A describer beside the backup: kept while the backup is not junk, and
        // junk with the option, which makes the backup junk too.
        let store = touch(".DS_Store");
        assert_eq!(is_junk_file(&store, &plain), !mac);
        assert!(is_junk_file(&store, &allowing));
        // Fail closed: an Emacs lock beside them is not overridable, and keeps
        // the describer with the option too.
        let lock = touch(".#report.bak");
        assert!(!is_junk_file(&lock, &allowing));
        assert_eq!(is_junk_file(&store, &allowing), !mac);
    }
}
