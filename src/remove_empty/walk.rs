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
//!    - with the unsafe option ([`Options::allow_unsafe`](crate::Options::allow_unsafe)), a regular file
//!      whose name only overridable unsafe rules match (`report.bak`); a
//!      folder is never affected by it;
//!
//!    and anything else is refused: a file that is not junk, a directory
//!    whose name is listed as unsafe (`.Trashes`) in any ASCII case of it
//!    (`.trashes`), or matched by a directory pattern (`.Trash-*`, all of
//!    which are unsafe), with or without `recursive`, a symbolic link, a
//!    special file, a mount point, a directory that carries named data
//!    streams (Windows). The refusals that can be predicted are predicted
//!    here too: directories this process may not modify, flags, sticky
//!    directories, access control lists, and (Windows) entries that another
//!    program holds open in a way the removal cannot share, entries that
//!    would linger on a volume without POSIX deletion, entries that another
//!    program is deleting, write-protected media and read-only shares (see
//!    [`Backend::check_deletable`]). If anything is refused, the error names
//!    the first offending entry and nothing has been removed. The check
//!    changes nothing at all, so a dry run, which is the check alone,
//!    changes nothing whatever happens to it; what only an attempt to
//!    delete can learn (on Windows, a file that a running program has
//!    loaded as an image, or another program's opportunistic lock that the
//!    deletion would have to break and that it does not let go of) is met
//!    in the removal, which then stops part-way, having removed only junk.
//! 2. **Remove.** The tree is walked again, and every entry is checked
//!    again at the moment it is removed: only junk is unlinked, and
//!    directories are removed with `rmdir`, which refuses a directory that
//!    is not empty. If an entry appeared after it was listed, the directory
//!    is listed again (a bounded number of times) and the newcomers are
//!    dealt with like any other entry, so junk that a file manager writes
//!    meanwhile does not stop the removal, while anything that is not junk
//!    does.
//!
//! # Every directory stays where the removal found it
//!
//! A handle follows its directory wherever the directory is moved, so a
//! directory of the tree moved elsewhere in mid-removal would otherwise be
//! emptied where it then lies, through its handle, and inside a junk folder
//! every file is junk whatever its name (finding RA2 of the review of the
//! Windows engines: a document written into a junk folder moved out of the
//! tree was deleted there). Two kinds of backend meet this in two ways
//! ([`Backend::pins_folders`]):
//!
//! - **A backend that pins its folders** (Windows) holds every folder the
//!   walk works in (the parent of the target, the target and every
//!   directory below it that the walk has entered) through a handle that
//!   shares no deletion: no other program can rename, move or delete any of
//!   them while the walk holds it, so none can leave its place, and the walk
//!   looks at no chain. A folder's own handle is given up just before the
//!   folder's removal (the deletion's own open would otherwise meet it), and
//!   the deletion, which opens the name afresh, must find the very folder
//!   the walk walked there (its identity), or it deletes nothing.
//! - **Any other backend** (the descriptor backend of Unix, whose rename
//!   cannot be refused by an open descriptor, and the path-based backend)
//!   has the walk look at the whole chain, from the parent of the target
//!   down to the directory concerned, before an entry is deleted, before a
//!   directory is listed again (after a refused `rmdir`, or before its
//!   describers) and before a directory is removed: the parent must still
//!   be the directory found at the path that the system read back from it
//!   when it was opened (see `located`), and below it what holds each name
//!   must be a directory with the identity that the directory's own handle
//!   reported when it was opened. Anything else stops the removal with
//!   [`MOVED`]: a directory gone from its place, or something else under
//!   its name. The one exception is a directory whose own name nothing
//!   holds any more when it is itself to be removed: someone else removed
//!   it, or took it away, and it is done with, as one that `rmdir` finds
//!   gone.
//!
//! The parent is looked at by its whole path, not by its name in the folder
//! above it, because the path is what the decision that the target lies
//! outside every unsafe folder was taken on (see `located`): the parent, or
//! any folder above it, moved during the removal (into a Trash, say) makes
//! that path name another directory, or none, and the removal stops before
//! it empties anything where the tree then lies (findings WALK-5 and TP9 of
//! the final review of the Windows engines: the parent was never looked
//! at, and a tree moved into a Trash with its parent was emptied there).
//! What one look cannot see is a folder above moved away and something put
//! in its place that leads, through a link, to the same parent.
//!
//! The whole chain is looked at, not the last directory alone, because a
//! folder moved out of the tree before the walk entered one of its
//! subfolders would otherwise have that subfolder emptied where it now lies
//! (the gap that the Python package's model of the system found; its walk
//! asks the same questions at the same moments). The cost is one look by
//! name per level of the chain for each deletion, relisting and removal,
//! and one look by path at the parent: a deletion at depth `d` below the
//! target costs `d + 2` looks, more than half a million for fifty thousand
//! files ten levels deep, and on a network share each look is a round trip.
//! It is paid because no single look can stand for the chain: each level
//! can be moved on its own, and only a look by name, in the directory
//! above, can tell that a level has left its place (its own handle reports
//! the same identity wherever it is). Pinning makes the move itself
//! impossible, which is cheaper and stronger, where the system offers it.
//!
//! Every backend gives up a directory's own handle just before the
//! directory is removed (the one code path, tested on every platform), and,
//! should the directory turn out not to be empty, opens it again by name to
//! list it anew: what it opens must be the directory the walk walked (its
//! identity), or the removal stops with [`MOVED`].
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
//! describers, and makes sure of each group as it goes. A companion is
//! grouped by what its name is (the companion pattern `._*` matches it),
//! whatever its verdict, so that `._x.tmp`, whose own unsafe rule (`.tmp`)
//! classifies it, is judged after the `x.tmp` it accompanies too (the second
//! hostile review of 0.4.0 found it grouped by its verdict, as an ordinary
//! entry, and removed first):
//!
//! - just before a companion is unlinked, its `NAME` is looked for again;
//!   if it is there and is not junk (it arrived after the check), or is a
//!   file or a folder on the list of reboot operations of Windows, the
//!   companion stays and the removal stops
//!   ([`NonJunkReason::Accompanies`]), unless, off macOS, its quiet period
//!   has passed and reading it shows, with certainty, that it holds no
//!   resource fork with content (never for a listed file or folder: finding
//!   L1 of the hostile review of 0.4.0). Inside a junk folder, where every
//!   file is junk and nothing is grouped, a companion (by its name) is
//!   looked at so too, for a file or a folder on the list alone (the second
//!   hostile review of 0.4.0 found the companion of a listed file deleted
//!   there). A companion that goes by its name alone, what it accompanies
//!   gone or junk, is judged as any name is, and its deletion is not bound
//!   to its times; one that goes by its content is (below). The folder's
//!   names are listed once for all its companions (finding Q1). The file
//!   found is judged by the name
//!   the folder stores, never by the spelling that the companion implies: a
//!   case-insensitive volume finds `THUMBS.DB` for `._Thumbs.db`, which the
//!   rules do not call junk, so a file found under another spelling keeps
//!   the companion too (finding WALK-6 of the final review). The name of
//!   `NAME` is taken from the companion's own name as the system stores it
//!   (UTF-16 units on Windows), never through text, which a name holding an
//!   unpaired surrogate is not (findings WALK-1 and TP1);
//! - before **each** describer is removed, the directory is listed again,
//!   and anything that arrived meanwhile is dealt with first, so a
//!   describer goes only when nothing it could describe is left, however
//!   long the describers before it took to go (a describer folder such as
//!   `.AppleDouble` may hold thousands of files; finding WALK-2 of the final
//!   review: the look came before the first describer only). The cost is
//!   one listing per describer, a handful per folder at most.
//!
//! What remains is the instant between the last look and the removal
//! itself, which no program can close on a live file system.
//!
//! # The look at each file before its unlink
//!
//! In the removal, every directory from the parent of the target down is
//! looked at (see above) before anything of a file is read or deleted, so
//! that the content of a `._NAME` is read only in a folder still in its
//! place. Then, on a backend that does not pin its folders (Unix, and the
//! path-based backend), the file's status is taken again immediately before
//! its unlink, relative to its folder's handle and without following
//! anything, and compared with the status it was judged by: what holds the
//! name must still be a regular file of the same identity (device and
//! inode), and, for a file judged by its age (`.tmp`) or by its content (a
//! `._NAME` read off macOS), its modification time and the newest of its
//! times must be the same; anything else keeps the file, and the removal
//! stops with [`MOVED`] or `CHANGED` (finding U1 of the hostile review of
//! 0.4.0: a rename race deleted a young `.tmp` in 29 of 200 trials). Such a
//! file of which no identity is known, at its judgement or at that look (the
//! path-based backend reads none off Unix), cannot be shown to be the file
//! judged, and is kept too, with `UNIDENTIFIED`: it fails closed. A file
//! judged by its name alone is still deleted without an identity, which
//! changes nothing of its judgement. What
//! remains is the interval between that look (`fstatat`) and the unlink
//! (`unlinkat`), two consecutive system calls on the same folder's
//! descriptor: Unix has no call that unlinks a name only if it still names
//! a given file, so a process that can write to the folder and renames
//! another file over the name in that interval has that file unlinked in
//! its place. A backend that pins its folders (Windows) binds each deletion
//! to the very file through a handle instead (`Backend::unlink_at` and
//! `Backend::unlink_aged`).
//!
//! # Junk directories
//!
//! A junk directory is removed whole only when it is met *inside* the tree.
//! Named as the target itself, it is judged entry by entry like any other
//! directory: `.AppleDouble` holds the metadata of the files beside it,
//! which may still exist. A directory listed as unsafe is refused even as
//! the target, and so is any directory inside one.
//!
//! Everything inside a junk directory is junk, whatever it is called: its
//! entries are not judged by name, so a folder named like an unsafe one
//! inside `__pycache__` goes with it (the owner's decision of 2nd December
//! 2026, which keeps the rule that a junk folder is removed whole).
//!
//! Every folder is judged by one judgement of folder names
//! (`classify_directory_bytes`): the target, every folder above it and every
//! folder met inside the tree alike. An exact rule decides alone; otherwise
//! an unsafe rule whose name equals the folder's without regard to ASCII
//! case, or an unsafe directory pattern that matches it so, refuses it.
//! The target alone is also compared by identity with the directory that
//! each unsafe rule names exactly (see `unsafe_by_identity`).
//!
//! # Order
//!
//! The check takes entries in the bytewise order of their names, depth
//! first, so the first offending entry reported is the same every time, and
//! the same as the Python package reports. The removal keeps that order
//! within each of its three groups.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::iter;
use std::path::{Component, Path, PathBuf};

use super::RemoveOutcome;
use super::backend::{
    Backend, CHANGED, DENIED, Identity, MOVED, MOVED_CLEANING, Meta, UNIDENTIFIED, differ, refusal,
    removal_blocker, same,
};
use crate::data::Platform;
use crate::data::{self, Rule};
use crate::error::{JetsamError, NonJunkReason, Result};
use crate::is_junk::{
    FileKind, Judge, NameVerdict, accompanied_name, classify_aged, classify_bytes,
    classify_directory_bytes, companion_rule, disposable_by_name, fork_checked, fork_is_empty,
    junk_by_age, lstat_error, quiet, unsafe_directory_rule,
};
use crate::pending::Pending;

use super::system_folders::{self, Protected};

/// The group of an entry in the order of the removal: ordinary entries
/// first, then companions, then describers (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Group {
    /// Anything that is neither a companion nor a describer.
    Ordinary,
    /// A companion file such as `._NAME`.
    Companion,
    /// A describer such as `.DS_Store` or `.AppleDouble`.
    Describer,
}

/// The group of the entry `name`, by what its name is (as a file or as a
/// directory, whichever it turns out to be), judged for `host`, the
/// platform the removal is made for: off macOS a `.DS_Store` is plain junk,
/// and so an ordinary entry; a name that the companion pattern `._*`
/// matches is a companion on every platform (off macOS it is read before it
/// goes: decision 14), **whatever its verdict** ([`companion_rule`]): the
/// second hostile review of 0.4.0 found `._x.tmp`, which its own unsafe rule
/// (`.tmp`) classifies, grouped as an ordinary entry by its verdict, and so
/// judged and removed before the `x.tmp` it accompanies.
pub(super) fn group(name: &[u8], host: Option<Platform>) -> Group {
    if matches!(
        classify_directory_bytes(name, host),
        NameVerdict::Describer(_)
    ) {
        return Group::Describer;
    }
    // A describer or a companion by its classification (`.DS_Store` on
    // macOS; `._x`), and then a companion by its name alone, whatever its
    // own rules say of it (`._x.tmp`).
    match classify_bytes(name, host) {
        NameVerdict::Describer(_) => Group::Describer,
        NameVerdict::Companion(_) => Group::Companion,
        _ if companion_rule(name).is_some() => Group::Companion,
        _ => Group::Ordinary,
    }
}

/// How the look at what a companion accompanies, just before the
/// companion's unlink in the removal, settles it (see `Walk::accompanied`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settled {
    /// It goes by its name alone: what it accompanies is gone, or junk. Its
    /// deletion, judged by its name as any name's, is not bound to its
    /// times.
    ByName,
    /// It goes by its content: off macOS, read with certainty as holding
    /// no resource fork with content, its quiet period passed. Its deletion
    /// is bound to it as it was read.
    ByContent,
    /// It stays, and the removal stops: what it accompanies arrived after
    /// the check and is not junk, or is on the list of reboot operations.
    Kept,
}

/// The unsafe directory rule whose exact name, looked up in `parent`, finds
/// the very directory that `target` describes.
///
/// A volume may reach one directory under many spellings: a case-insensitive
/// one folds Unicode case (`.Traſhes`, with a long s, opens `.Trashes`), and
/// Windows resolves 8.3 short names (`TRASHE~1`). The judgement of the name
/// ([`unsafe_directory_rule`]) folds ASCII case alone, so the directory each
/// unsafe rule names exactly is also compared with the target by identity
/// (device and inode), where the platform gives one. This is the target's
/// alone: comparing every folder met inside a tree with every unsafe rule
/// so would cost a look-up of each unsafe name in every folder walked. A
/// directory pattern names no directory to look up, and has no part here.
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
/// Windows), unless it is taken exactly (see [`exact`]), when it is
/// returned as given.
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
    if exact(path.as_os_str().as_encoded_bytes()) {
        Ok(Cow::Borrowed(path))
    } else {
        std::path::absolute(path).map(Cow::Owned)
    }
}

/// Whether Windows takes the path whose encoded bytes are `path` exactly,
/// name for name: the verbatim form (`\\?\`) and the form of the NT object
/// namespace (`\??\`), which `CreateFileW` and `NtOpenFile` both take as it
/// is (the standard library's own handling of long paths treats both as
/// verbatim), and which the Python package takes exactly too.
///
/// `std::path::absolute` knows only the first: given `\??\C:\x\album`, it
/// asked `GetFullPathNameW`, which made `C:\??\C:\x\album` of it, a path on
/// the current drive that names nothing, and the removal failed naming a
/// path the user never gave (findings RW-4, WALK-10 and TP10 of the final
/// review of the Windows engines). Compiled everywhere, so that it is
/// tested everywhere.
#[cfg(any(windows, test))]
fn exact(path: &[u8]) -> bool {
    path.starts_with(br"\\?\") || path.starts_with(br"\??\")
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

/// The refusal of the root of a file system as the directory to remove.
pub(crate) const ROOT_REMOVED: &str = "the root of a file system cannot be removed";

/// What a path that ends in a separator, or in a separator and `.`, after a
/// symbolic link in its last name (`link/`, `link/.`) names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trailing {
    /// The link itself, exactly as without the separator, which the
    /// removal then refuses as a link: a removal never follows a link to
    /// its target, whatever follows its name (the owner's decision of 2nd
    /// December 2026, fail safe: as POSIX resolves it, `remove-empty-dir
    /// link/` would remove the directory that the link leads to and leave
    /// the link dangling, where 0.3.1 refused it).
    Link,
    /// The directory that the link leads to, as POSIX resolves it (`ls
    /// link/`): a cleaning, which removes no folder, cleans it, and the link
    /// stays (a minor finding of the hostile review of 0.4.0).
    Directory,
}

/// Resolves the path given into the directory to remove (see
/// [`resolve_target`]), refusing the root of a file system as one that
/// cannot be removed, since a removal opens its target through its parent,
/// which a root does not have. A link in the last name is the target, with
/// a trailing separator too ([`Trailing::Link`]), and is refused as a link.
pub(crate) fn resolve(path: &Path) -> Result<Target> {
    resolve_target(path, Trailing::Link)?.map_err(|_| JetsamError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(io::ErrorKind::InvalidInput, ROOT_REMOVED.to_owned()),
    })
}

/// Resolves the path given into the directory to work on: to remove, or
/// to clean: `Ok` its parent and its name, or `Err` the canonical path of a
/// root, which has no parent (`/`; on Windows a drive's root, `E:\`, a
/// share's, `\\server\share\`, or a volume's, `\\?\Volume{…}\`).
///
/// The last component is not followed if it is a symbolic link (a link is
/// not a directory). A path that ends in a separator, or in `/.`, after a
/// link (`link/`, `link/.`) names the link itself for a removal
/// ([`Trailing::Link`]), and for a cleaning ([`Trailing::Directory`]), as
/// POSIX resolves it, the directory that the link leads to (`ls link/`),
/// which is then made canonical like the paths below; the directory so
/// reached is judged by its own name, path and identity as any target, and
/// the link itself is never removed. Whether the path goes through its last
/// name is read from the path as given: on Windows the path is then read as
/// Windows reads it (see [`as_windows_reads`]), which makes `link` of
/// `link\.`, so that `link\.` goes through there too, as it does on Unix. A
/// path that ends in `.`, `..` or a root is then made canonical, because
/// those components name a directory only through another one.
pub(crate) fn resolve_target(
    path: &Path,
    trailing: Trailing,
) -> Result<std::result::Result<Target, PathBuf>> {
    if path.as_os_str().is_empty() {
        return Err(JetsamError::NotFound(path.to_path_buf()));
    }
    let through =
        trailing == Trailing::Directory && goes_through(path.as_os_str().as_encoded_bytes());
    let path = as_windows_reads(path).map_err(|cause| lstat_error(path, cause))?;
    let path = path.as_ref();
    if let Some(target) = split(path)
        && !(through
            && fs::symlink_metadata(target.parent.join(&target.name))
                .is_ok_and(|found| found.file_type().is_symlink()))
    {
        return Ok(Ok(target));
    }
    // "x/..", "." and the like name a directory only through another one.
    // The system is asked first, following links, whether the path names a
    // directory at all: "file/.." does not, and canonicalize alone answers
    // that differently from one platform to another (macOS drops the ".."
    // against a file by text), so asking first makes every platform say
    // "not found", as the Python package does. Either failure is reported
    // in the same way (a link that leads nowhere is not found; one that leads
    // to a file is not a directory: see path_error). A path that leads to
    // something other than a directory is otherwise refused by open_target,
    // which examines the target itself.
    let canonical = fs::metadata(path)
        .and_then(|_| fs::canonicalize(path))
        .map_err(|cause| {
            let led_to = split(path).map(|target| fs::metadata(target.parent.join(&target.name)));
            path_error(path, cause, led_to)
        })?;
    Ok(split(&canonical).ok_or(canonical))
}

/// The error of the path `path` that could not be examined or made
/// canonical (`cause`), `led_to` being what its last name leads to,
/// followed, where it has one (only a link given with a trailing separator,
/// `link/` or `link/.`, is examined so): a link to something other than a
/// directory is not a directory, of the kind of what it leads to, as the
/// link is without the separator (the second review of 0.4.0: it was
/// reported as not found), whether the system answered for the path with
/// the separator that it is not a directory (`ENOTDIR`) or, as some
/// releases of macOS may, that it is not there (`ENOENT`); anything else as
/// [`lstat_error`] maps it, after [`canonical_error`].
fn path_error(
    path: &Path,
    cause: io::Error,
    led_to: Option<io::Result<fs::Metadata>>,
) -> JetsamError {
    let through_a_file = matches!(
        cause.kind(),
        io::ErrorKind::NotADirectory | io::ErrorKind::NotFound
    );
    let kind = through_a_file
        .then_some(led_to)
        .flatten()
        .and_then(io::Result::ok)
        .filter(|found| !found.is_dir())
        .map(|found| FileKind::of(&found));
    match kind {
        Some(kind) => JetsamError::NotADirectory {
            path: path.to_path_buf(),
            kind,
        },
        None => lstat_error(path, canonical_error(cause, cfg!(target_vendor = "apple"))),
    }
}

/// The words of a path that could not be made canonical because it is
/// longer than macOS can report (the same words as the Python package's).
pub(crate) const TOO_LONG: &str = "its path is longer than macOS can report (MAXPATHLEN: 1,024 bytes, the terminating NUL included)";

/// `ERANGE` of `<errno.h>` ("Result too large"), the same on macOS and Linux.
const ERANGE: i32 = 34;

/// The error of a path that could not be examined or made canonical
/// (`cause`): on macOS
/// (`apple`), where the C library's `realpath` answers `ERANGE` ("Result too
/// large") for a path reached from a current folder that lies deeper than
/// `MAXPATHLEN` (1,024 bytes), an error in words of its own ([`TOO_LONG`],
/// of the kind of `ENAMETOOLONG`), as the Python package reports it; any
/// other, and anything elsewhere, as it came.
fn canonical_error(cause: io::Error, apple: bool) -> io::Error {
    if apple && cause.raw_os_error() == Some(ERANGE) {
        io::Error::new(io::ErrorKind::InvalidFilename, TOO_LONG)
    } else {
        cause
    }
}

/// Whether the path whose encoded bytes are `path` goes through its last
/// name: it ends in a separator of the platform (`/`, and on Windows `\`
/// too), or in a separator and a `.`, after which POSIX resolves a link in
/// the last name to what it leads to.
fn goes_through(path: &[u8]) -> bool {
    let separator = |byte: &u8| std::path::is_separator(char::from(*byte));
    match path {
        [.., last] if separator(last) => true,
        [.., before, b'.'] => separator(before),
        _ => false,
    }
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
pub(super) fn crosses(parent: &Meta, child: &Meta) -> bool {
    differ(parent.device, child.device) || differ(parent.mount, child.mount)
}

/// Whether the folder `dir`, whose entries `entries` are already listed, is
/// the root of an installation of Windows (see `system_folders`): one of its
/// entries named `Windows`, in any ASCII case, is a folder that holds a
/// folder named `System32`, in any ASCII case. Nothing is asked of the
/// system but where an entry is named `Windows`: then that folder is opened
/// and listed, and a `System32` in it looked at. A `Windows` that cannot be
/// opened or listed for another reason than not being a folder counts (it
/// fails closed).
pub(super) fn holds_windows<B: Backend>(backend: &B, dir: &B::Dir, entries: &[OsString]) -> bool {
    entries
        .iter()
        .filter(|name| name.as_encoded_bytes().eq_ignore_ascii_case(b"windows"))
        .any(|name| {
            let windows = match backend.open_dir_at(dir, name) {
                Ok(windows) => windows,
                Err(cause) => {
                    return !matches!(
                        cause.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    );
                }
            };
            backend.list(&windows).map_or(true, |inner| {
                inner
                    .iter()
                    .filter(|inner| inner.as_encoded_bytes().eq_ignore_ascii_case(b"system32"))
                    .any(|inner| match backend.stat_at(&windows, inner) {
                        Ok(found) => found.kind == FileKind::Directory,
                        Err(cause) => cause.kind() != io::ErrorKind::NotFound,
                    })
            })
        })
}

/// Turns the answer of [`Backend::check_deletable`] about the entry shown as
/// `path` into the error of a predicted refusal, with its own reason: the
/// [`Refusal`](super::backend::Refusal) that the backend's error carries
/// (Windows says why itself), or, for a plain denial of the system (the
/// access control lists of macOS), [`DENIED`]. Only a refusal counts: a
/// system that cannot answer the question is not taken to refuse.
pub(super) fn deletion_denied(path: &Path, answer: io::Result<()>) -> Result<()> {
    let Err(cause) = answer else {
        return Ok(());
    };
    if let Some(found) = refusal(&cause) {
        return Err(blocked_as(path.to_path_buf(), found.kind, found.reason));
    }
    if cause.kind() == io::ErrorKind::PermissionDenied {
        return Err(blocked_as(
            path.to_path_buf(),
            io::ErrorKind::PermissionDenied,
            DENIED,
        ));
    }
    Ok(())
}

/// The error for a directory that could not be opened (shown as `path`),
/// other than one that is not there, which each caller decides on itself.
///
/// A backend that pins its folders (see [`Backend::pins_folders`]) opens
/// each without sharing its deletion, so another program that holds the
/// folder with the right to delete it, or without sharing its reading,
/// makes the open fail with a [`Refusal`](super::backend::Refusal) of
/// `IN_USE`: the refusal that another program's
/// handle causes, reported with its own reason, as `check_deletable`
/// predicts it for an entry, in either phase. Any other failure is reported
/// as it came: a busy device of Unix (`EBUSY`, which a FUSE file system may
/// return) is no program's handle, and says what it is (finding WALK-9 of
/// the final review of the Windows engines; the Python package did so
/// already).
pub(super) fn opening_error(path: PathBuf, cause: io::Error) -> JetsamError {
    match refusal(&cause) {
        Some(found) => blocked_as(path, found.kind, found.reason),
        None => JetsamError::Io {
            path,
            source: cause,
        },
    }
}

/// The error for an entry whose removal the check predicts will be refused.
pub(super) fn blocked(path: PathBuf, reason: &str) -> JetsamError {
    blocked_as(path, io::ErrorKind::PermissionDenied, reason)
}

/// The error for an entry whose removal the check predicts will be refused,
/// with the kind of error that the refusal would bring.
pub(super) fn blocked_as(path: PathBuf, kind: io::ErrorKind, reason: &str) -> JetsamError {
    JetsamError::Io {
        path,
        source: io::Error::new(kind, reason.to_owned()),
    }
}

/// The chain of directories that holds the entry being dealt with: the
/// parent of the target, which holds the first frame, the frames of the
/// directories from the target down to the one that holds `frame`, and the
/// frame of the entry's own directory, each holding the next.
///
/// The walk keeps the directory it works in off its stack while it deals
/// with one of its entries (so that it can enter a subdirectory), so the
/// chain is the stack and that frame together.
struct Chain<'w, D> {
    /// The parent of the target, which holds the target under its name.
    parent: &'w D,
    /// The frames from the target down, each holding the next; the last
    /// holds `frame` (none when `frame` is the target's own).
    above: &'w [Frame<D>],
    /// The frame of the directory that holds the entry.
    frame: &'w Frame<D>,
}

impl<'w, D> Chain<'w, D> {
    /// Every frame of the chain, from the target down to the entry's own
    /// directory.
    fn frames(&self) -> impl Iterator<Item = &'w Frame<D>> + use<'w, D> {
        self.above.iter().chain(iter::once(self.frame))
    }
}

/// One directory being walked.
pub(super) struct Frame<D> {
    /// The open directory: given up just before the directory's removal,
    /// and opened anew if the removal finds it not empty (see
    /// [`Walk::finish`]).
    pub(super) dir: D,
    /// Its metadata.
    pub(super) meta: Meta,
    /// Its name within its parent.
    pub(super) name: OsString,
    /// Its path within the tree (empty for the root of the tree).
    pub(super) relative: PathBuf,
    /// Its entries, sorted bytewise.
    pub(super) entries: Vec<OsString>,
    /// The index of the next entry to deal with.
    pub(super) next: usize,
    /// How many times it has been listed again after a refused `rmdir`.
    pub(super) relists: u8,
    /// Whether it is (or lies inside) a junk directory, whose regular files
    /// and directories are junk whatever their names.
    pub(super) junk: bool,
    /// Whether the removal has made sure, by listing the directory again,
    /// that only describers are left in it (see the module docs).
    pub(super) gated: bool,
    /// The names the directory stores, listed once, the first time a
    /// companion of it needs them (see [`Walk::stored`]), and forgotten
    /// whenever the directory is listed again (finding Q1 of the hostile
    /// review of 0.4.0: each companion listed its whole folder again).
    pub(super) names: RefCell<Option<HashSet<Vec<u8>>>>,
}

/// Which phase a walk performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    /// Check everything; change nothing.
    Check,
    /// Remove, checking each entry again as it goes.
    Remove,
}

/// Where the parent of the target lies, for a backend that does not pin its
/// folders (see the module docs): the path at which it was located when it
/// was opened, and its identity then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Place {
    /// The path at which the parent was located (see [`located`]): the one
    /// on which the decision that the target lies outside every unsafe
    /// folder was taken.
    pub(super) path: PathBuf,
    /// The parent's identity, read from its own handle.
    pub(super) identity: Identity,
    /// The parent as the errors show it: the path given for it.
    pub(super) shown: PathBuf,
}

/// One run of the algorithm on one tree.
pub(super) struct Walk<'a, B: Backend> {
    /// The file-system operations.
    pub(super) backend: &'a B,
    /// The path as given, from which the paths in errors are built.
    pub(super) display: &'a Path,
    /// How the removal judges names: its options (whether directories that
    /// are not junk directories are entered, and whether overridable unsafe
    /// files count as junk), and the platform it judges for.
    pub(super) judge: Judge,
    /// The effective user of the process, for the sticky rule.
    pub(super) euid: Option<u32>,
    /// Where the parent of the target lies, looked at with the rest of the
    /// chain; `None` for a backend that pins its folders, which holds the
    /// parent in its place.
    pub(super) place: Option<Place>,
    /// Where the target lies (its parent's path joined with its name, or a
    /// root): a folder met in the walk lies at this joined with its path
    /// relative to the target, by which a share that a FUSE client shows is
    /// told (see `Protected::entered`).
    pub(super) at: PathBuf,
    /// The files that Windows renames or deletes at its next start, which
    /// are never junk (see `crate::pending`); empty elsewhere.
    pub(super) pending: Pending,
    /// Whether this walk is a cleaning's, which removes no folder, and so
    /// reports a folder that left its place in words of its own
    /// ([`MOVED_CLEANING`]).
    pub(super) cleaning: bool,
    /// The folders of the operating system and of installed software, none
    /// of which the walk enters (see `system_folders`).
    pub(super) protected: &'a Protected,
    /// Whether the walk is to stop (the programs' flag, set by a signal),
    /// asked before each entry, so that it stops between two removals.
    pub(super) stop: Stop<'a>,
}

/// Whether a walk is to stop: asked before each entry (see [`Walk::stop`]).
pub(crate) type Stop<'s> = &'s dyn Fn() -> bool;

/// A walk that never stops before its end: the libraries' own.
pub(crate) const NEVER: Stop<'static> = &never;

/// Never: the answer of [`NEVER`].
const fn never() -> bool {
    false
}

/// The words of the error with which a removal stops when it is told to
/// (see [`Walk::stop`]): a signal to the program that runs it. The programs
/// report the signal itself.
pub(crate) const STOPPED: &str = "it was interrupted";

impl<B: Backend> Walk<'_, B> {
    /// Whether the file or folder `name` of the folder of `frame`, examined
    /// as `meta`, is on the list of reboot operations of Windows (see
    /// `crate::pending`): by its identity, or by its final path, read back
    /// from its folder's handle, or, by a backend that reads no path back
    /// (the path-based one), the canonical path of the path at which the
    /// walk found it; where neither identity nor path can be had, it is
    /// taken to be listed, and kept (it fails closed). A folder on the list
    /// is never removed, and keeps the companion beside it.
    pub(super) fn held_for_restart(
        &self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
        meta: &Meta,
    ) -> bool {
        self.pending.holds(meta.identity(), || {
            self.backend
                .dir_path(&frame.dir)
                .map(|folder| folder.join(name))
                .or_else(|| fs::canonicalize(self.shown(&frame.relative.join(name))).ok())
        })
    }

    /// Whether the directory of `frame` stores an entry named exactly
    /// `name`: from its names, listed through the backend the first time a
    /// companion of it asks, and kept for every other (see [`Frame::names`]).
    /// A case-insensitive volume finds `photo.JPG` when asked for
    /// `photo.jpg`, and the rules compare names exactly, so a verdict must
    /// rest on the name the folder stores, never on the spelling that found
    /// it. A failure to list is returned, and asked again the next time.
    pub(super) fn stored(&self, frame: &Frame<B::Dir>, name: &OsStr) -> io::Result<bool> {
        let mut names = frame.names.borrow_mut();
        if names.is_none() {
            *names = Some(
                self.backend
                    .list(&frame.dir)?
                    .iter()
                    .map(|listed| listed.as_encoded_bytes().to_vec())
                    .collect(),
            );
        }
        Ok(names
            .as_ref()
            .is_some_and(|names| names.contains(name.as_encoded_bytes())))
    }

    /// Takes the status of the regular file `name` of the folder of `frame`
    /// again, immediately before its unlink, and compares it with `meta`, the
    /// status it was judged by (finding U1 of the hostile review of 0.4.0;
    /// see the module docs): what holds the name must be a regular file of
    /// the same identity, and, where its judgement rested on its times
    /// (`bound`: its age, or its content), with the same modification time
    /// and the same newest time, and an identity known both then and now
    /// (one unknown cannot show that the file is the one judged, so the
    /// file is kept: it fails closed). `Ok(true)` if so; `Ok(false)` if
    /// nothing holds the name any more (it is gone, and nothing is deleted);
    /// an error to report, the file kept, otherwise ([`MOVED`] for another
    /// object, `CHANGED` for a time that changed, `UNIDENTIFIED` for an
    /// identity unknown, or the failure to look). A file judged by its name
    /// alone needs no identity, and is deleted without one, as before: what
    /// holds its name is judged by that name too. Asked only where the
    /// backend does not pin its folders, whose deletions it binds to the
    /// object itself.
    pub(super) fn unchanged(
        &self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
        meta: &Meta,
        bound: bool,
    ) -> io::Result<bool> {
        let now = match self.backend.stat_at(&frame.dir, name) {
            Ok(now) => now,
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(cause) => return Err(cause),
        };
        if now.kind != FileKind::RegularFile || now.identity().differs(meta.identity()) {
            return Err(io::Error::other(MOVED));
        }
        if bound {
            // A time that differs says what happened, so it is told first.
            if now.modified != meta.modified || now.newest != meta.newest {
                return Err(io::Error::other(CHANGED));
            }
            // Without an identity, then or now, nothing shows that the file
            // is the one judged: it stays.
            if !(meta.identity().known() && now.identity().known()) {
                return Err(io::Error::other(UNIDENTIFIED));
            }
        }
        Ok(true)
    }

    /// The path to show for an entry of the tree.
    pub(super) fn shown(&self, relative: &Path) -> PathBuf {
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
    pub(super) fn list_ordered(
        &self,
        dir: &B::Dir,
        phase: Phase,
        junk: bool,
    ) -> io::Result<Vec<OsString>> {
        let mut names = self.backend.list(dir)?;
        names.sort_unstable_by(|left, right| left.as_encoded_bytes().cmp(right.as_encoded_bytes()));
        if phase == Phase::Remove && !junk {
            // A stable sort keeps the bytewise order within each group.
            names.sort_by_key(|name| group(name.as_encoded_bytes(), self.judge.host));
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

    /// Deals with the entry `name` of the last directory of `chain`: counts
    /// or removes junk, refuses anything that is not junk, and returns the
    /// frame of a subdirectory to enter. An entry that has vanished is
    /// skipped.
    fn visit(
        &self,
        chain: &Chain<'_, B::Dir>,
        name: &OsStr,
        phase: Phase,
        outcome: &mut RemoveOutcome,
    ) -> Result<Option<Frame<B::Dir>>> {
        let frame = chain.frame;
        let relative = frame.relative.join(name);
        let meta = match self.backend.stat_at(&frame.dir, name) {
            Ok(meta) => meta,
            // Marked for deletion by another program, which still holds it
            // (Windows): its name stays, so its folder cannot be removed
            // until that program closes it, which the check foresees
            // (finding TP2 of the final review of the Windows engines). In
            // the removal it has gone as far as this removal is concerned.
            Err(cause) if phase == Phase::Check && cause.kind() == io::ErrorKind::NotFound => {
                return match refusal(&cause) {
                    Some(found) => Err(blocked_as(self.shown(&relative), found.kind, found.reason)),
                    None => Ok(None),
                };
            }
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
                self.visit_file(chain, name, &meta, &relative, phase, outcome)?;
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

    /// Deals with a regular file of the last directory of `chain`: counts it
    /// (check) or unlinks it (remove) if it is junk, and refuses it
    /// otherwise.
    fn visit_file(
        &self,
        chain: &Chain<'_, B::Dir>,
        name: &OsStr,
        meta: &Meta,
        relative: &Path,
        phase: Phase,
        outcome: &mut RemoveOutcome,
    ) -> Result<()> {
        let frame = chain.frame;
        // A file on the list of reboot operations of Windows is never junk,
        // whatever its name or age, in a junk folder too: its verdict is
        // that, before any its name would give (as classify's), so that a
        // listed file is refused for that reason whatever its name.
        if self.held_for_restart(frame, name, meta) {
            return Err(JetsamError::ContainsNonJunk {
                path: self.shown(relative),
                reason: NonJunkReason::PendingReboot,
            });
        }
        // The file's age, from the status just read through its folder's
        // handle: a rule that judges by age (.tmp) is judged by it here, in
        // each phase, as the name is.
        let age = self.judge.age_of(meta.modified, meta.newest);
        // Every directory from the parent of the target down to the file's
        // own must still be where the removal found it before anything of
        // the file is read or deleted: looked at here, unless the backend
        // pins its folders, so that none of them can have moved (see the
        // module docs).
        if phase == Phase::Remove && !self.backend.pins_folders() {
            self.require_in_place(chain.parent, chain.frames())?;
        }
        // Inside a junk directory every file is junk; elsewhere the name
        // decides (an overridable one too, with the unsafe option; one old
        // enough, where a rule judges by age), and companions and
        // describers count as junk (see the module docs).
        let mut read = false;
        let reason = if frame.junk {
            // But for the companion of a file or a folder on the list of
            // reboot operations, which stays with it (finding L1, inside a
            // junk folder too: the second hostile review of 0.4.0), looked
            // for in the removal just before the companion's unlink, as
            // every companion outside junk is; the check, as there, counts
            // it as junk, and refuses the listed file itself.
            match phase {
                Phase::Remove => self
                    .accompanies_listed(frame, name)
                    .map_err(|source| JetsamError::Io {
                        path: self.shown(relative),
                        source,
                    })?
                    .map(NonJunkReason::Accompanies),
                Phase::Check => None,
            }
        } else {
            match classify_aged(name.as_encoded_bytes(), self.judge, age) {
                // In the removal, a companion is looked at once more, just
                // before it is unlinked.
                NameVerdict::Companion(rule) if phase == Phase::Remove => {
                    match self.accompanied(frame, name, rule, meta, relative)? {
                        Settled::ByName => None,
                        Settled::ByContent => {
                            read = true;
                            None
                        }
                        Settled::Kept => Some(NonJunkReason::Accompanies(rule)),
                    }
                }
                verdict => verdict.refusal_for(name.as_encoded_bytes(), self.judge, age),
            }
        };
        if let Some(reason) = reason {
            return Err(JetsamError::ContainsNonJunk {
                path: self.shown(relative),
                reason,
            });
        }
        // The deletion is bound to the file as it was judged where the
        // verdict rested on its age or on its content (a companion read off
        // macOS just now); see below. A companion released by its name
        // alone (what it accompanies gone, or junk) is judged as any name is,
        // and its deletion, as theirs, is not bound to its times: the second
        // hostile review of 0.4.0 found every companion off macOS bound, so
        // that where no identity could be had the removal refused an orphan
        // that the cleaning deleted. The check reads no companion, and so
        // predicts none bound.
        let bound = !frame.junk && (junk_by_age(name.as_encoded_bytes(), self.judge, age) || read);
        if phase == Phase::Check {
            // Predict the refusals that flags, sticky directories and access
            // control lists cause, and those of a bound deletion.
            if let Some(reason) = removal_blocker(&frame.meta, meta, self.euid) {
                return Err(blocked(self.shown(relative), reason));
            }
            let checked = if bound {
                self.backend.check_deletable_bound(&frame.dir, name)
            } else {
                self.backend.check_deletable(&frame.dir, name)
            };
            deletion_denied(&self.shown(relative), checked)?;
            outcome.files_removed += 1;
            return Ok(());
        }
        // The file must still be the one just examined: a backend that can
        // bind its deletion to an object (Windows) refuses any other, and,
        // where the verdict rested on the file's age or on its content (a
        // companion read off macOS: `bound`), one that has changed since (its
        // newest time is another: it stays); on any other backend its status
        // is taken again, immediately before the unlink, and compared
        // (finding U1; see the module docs).
        if !self.backend.pins_folders() {
            match self.unchanged(frame, name, meta, bound) {
                Ok(true) => {}
                // Removed by someone else meanwhile: nothing to do.
                Ok(false) => return Ok(()),
                Err(source) => {
                    return Err(JetsamError::Io {
                        path: self.shown(relative),
                        source,
                    });
                }
            }
        }
        let unlinked = if bound {
            self.backend
                .unlink_aged(&frame.dir, name, meta.identity(), meta.newest)
        } else {
            self.backend.unlink_at(&frame.dir, name, meta.identity())
        };
        match unlinked {
            Ok(()) => outcome.files_removed += 1,
            // Removed by someone else meanwhile, or (Windows, where the
            // deletion takes effect only once every handle has closed)
            // marked and still held by another program: not counted, since
            // only a deletion that has taken effect is.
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
    ///
    /// The accompanied name is taken from the companion's own name as the
    /// system stores it ([`accompanied_name`]: UTF-16 units on Windows, so
    /// that a name holding an unpaired surrogate is looked for, findings
    /// WALK-1 and TP1 of the final review of the Windows engines). What is
    /// found under it is judged by the name the folder stores: on a
    /// case-insensitive volume the look may find another spelling
    /// (`THUMBS.DB` for `._Thumbs.db`), which the rules judge on its own, so
    /// a file found that the folder does not store under exactly that name
    /// keeps the companion (finding WALK-6), as `is_junk` keeps it. How it
    /// settles the companion says whether its deletion is bound to it (see
    /// [`Settled`]).
    fn accompanied(
        &self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
        rule: &'static Rule,
        own: &Meta,
        relative: &Path,
    ) -> Result<Settled> {
        let io_error = |source: io::Error| JetsamError::Io {
            path: self.shown(relative),
            source,
        };
        // classify_bytes only gives a Companion verdict to a name with a
        // target, which accompanied_name finds the same way, so the empty
        // default never decides anything.
        let target = accompanied_name(rule, name).unwrap_or_default();
        let meta = match self.backend.stat_at(&frame.dir, &target) {
            Ok(meta) => meta,
            // Gone: the companion accompanies nothing.
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(Settled::ByName),
            Err(cause) => return Err(io_error(cause)),
        };
        // A file on the list of reboot operations of Windows stays, and so
        // does its companion, whatever it holds: it is never read (finding
        // L1 of the hostile review of 0.4.0); and so does a folder on the
        // list, which takes its contents with it at the restart (the second
        // hostile review of 0.4.0).
        if self.held_for_restart(frame, &target, &meta) {
            return Ok(Settled::Kept);
        }
        // The names of the folder, listed once for all its companions.
        let stored = self.stored(frame, &target).map_err(io_error)?;
        // A companion of a companion counts with the files that will go
        // (as its own rules and its age judge it: an old ._x.tmp is a
        // companion too); anything else must be disposable by its own name
        // (an overridable file with the unsafe option).
        let bytes = target.as_encoded_bytes();
        let age = self.judge.age_of(meta.modified, meta.newest);
        let disposable = stored
            && (disposable_by_name(bytes, meta.kind, age, self.judge)
                || (meta.kind == FileKind::RegularFile
                    && matches!(
                        classify_aged(bytes, self.judge, age),
                        NameVerdict::Companion(_)
                    )));
        if disposable {
            return Ok(Settled::ByName);
        }
        // Off macOS a ._NAME beside a file that stays goes only if it holds
        // no resource fork with content (decision 14), once its quiet period
        // has passed, read now, through a descriptor or handle opened
        // relative to its folder; the file read must be the one examined,
        // unchanged, or it is kept.
        Ok(
            if fork_checked(rule, self.judge.host)
                && quiet(self.judge, own.newest)
                && self.fork_is_empty(frame, name, own)
            {
                Settled::ByContent
            } else {
                Settled::Kept
            },
        )
    }

    /// Whether the companion `name`, of the directory of `frame`, examined
    /// with the status `own`, holds no resource fork with content (see
    /// [`fork_is_empty`]), read through the backend: what is read must be
    /// the file examined (its identity), unchanged since (its newest time),
    /// or nothing is certain and the companion is kept, as it is when the
    /// reading fails.
    pub(super) fn fork_is_empty(&self, frame: &Frame<B::Dir>, name: &OsStr, own: &Meta) -> bool {
        self.read_fork(frame, name, own).unwrap_or(false)
    }

    /// As [`Self::fork_is_empty`], telling a reading that failed (an error
    /// of the system, a reading that another program's oplock held beyond
    /// the limits: see `Backend::read_at`) from one that read with
    /// certainty, or found the file changed, or gone, which is no failure
    /// (`Ok(false)`: the companion is kept, or is no longer there): the
    /// cleaning reports the failures (see `clean.rs`).
    pub(super) fn read_fork(
        &self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
        own: &Meta,
    ) -> io::Result<bool> {
        let mut changed = false;
        let read = fork_is_empty(|offset, len| {
            let excerpt = self.backend.read_at(&frame.dir, name, offset, len)?;
            if excerpt.identity.differs(own.identity()) || excerpt.newest != own.newest {
                changed = true;
                return Err(io::Error::other(MOVED));
            }
            Ok((excerpt.bytes, excerpt.size))
        });
        match read {
            Err(_) if changed => Ok(false),
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(false),
            other => other,
        }
    }

    /// The companion rule of the entry `name` of the folder of `frame`, if
    /// its name makes it a companion ([`companion_rule`], whatever its
    /// verdict) of a file or a folder that is there and is on the list of
    /// reboot operations of Windows, which keeps it, whatever it holds
    /// (finding L1): asked inside a junk folder, where every other file is
    /// junk (the second hostile review of 0.4.0 found the companion of a
    /// listed file deleted there, by the removal and by the cleaning).
    /// Where the list names nothing (off Windows, or while it cannot be
    /// read), nothing is looked at. A failure to look is returned, and the
    /// caller keeps the companion.
    pub(super) fn accompanies_listed(
        &self,
        frame: &Frame<B::Dir>,
        name: &OsStr,
    ) -> io::Result<Option<&'static Rule>> {
        if self.pending.is_empty() {
            return Ok(None);
        }
        let Some(rule) = companion_rule(name.as_encoded_bytes()) else {
            return Ok(None);
        };
        // companion_rule only gives a rule to a name with a target, which
        // accompanied_name finds the same way, so the empty default never
        // decides anything.
        let target = accompanied_name(rule, name).unwrap_or_default();
        match self.backend.stat_at(&frame.dir, &target) {
            Ok(meta) => Ok(self.held_for_restart(frame, &target, &meta).then_some(rule)),
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(cause) => Err(cause),
        }
    }

    /// The words with which this walk reports a folder that has left its
    /// place: [`MOVED`] for a removal, [`MOVED_CLEANING`] for a cleaning,
    /// which removes no folder.
    pub(super) const fn moved_words(&self) -> &'static str {
        if self.cleaning { MOVED_CLEANING } else { MOVED }
    }

    /// The error that stops the removal when the directory at `relative` in
    /// the tree has left its place, or something else holds its name (in a
    /// cleaning's own words: see [`Self::moved_words`]).
    pub(super) fn moved(&self, relative: &Path) -> JetsamError {
        JetsamError::Io {
            path: self.shown(relative),
            source: io::Error::other(self.moved_words()),
        }
    }

    /// Whether the directory `name`, walked with the status `meta` and found
    /// at `relative` in the tree, still holds its name in `container`, the
    /// directory above it (finding RA2 of the review of the Windows engines;
    /// see the module docs).
    ///
    /// One look, by name: what holds the name must be a directory with the
    /// identity (device and inode) that the directory's own handle reported
    /// when it was opened (`meta`, the frame's status), or the removal
    /// stops with [`MOVED`]. Nothing at all under the name is `false`:
    /// someone else removed the directory, or took it away, and it is no
    /// longer part of the tree. A failure to look is reported for the
    /// directory. A backend without identities (the path-based backend of
    /// Windows) compares the kind alone, as the Python package's does.
    ///
    /// The identity is the one recorded at the opening, not one read from
    /// the handle again: a handle reports the same identity wherever its
    /// directory lies, so a second read would add a look and tell nothing,
    /// and the path-based backend, whose "handle" is the path itself, could
    /// only ever find the directory now at that path there.
    pub(super) fn in_place(
        &self,
        container: &B::Dir,
        name: &OsStr,
        meta: &Meta,
        relative: &Path,
    ) -> Result<bool> {
        let now = match self.backend.stat_at(container, name) {
            Ok(now) => now,
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(cause) => {
                return Err(JetsamError::Io {
                    path: self.shown(relative),
                    source: cause,
                });
            }
        };
        if now.kind != FileKind::Directory || now.identity().differs(meta.identity()) {
            return Err(self.moved(relative));
        }
        Ok(true)
    }

    /// Requires every directory of `chain`, from the target down, to hold
    /// its name in the directory above it (`parent` holds the first), or
    /// stops the removal with [`MOVED`], naming the first that does not: a
    /// directory gone from its place has left the tree as far as this
    /// removal knows, and nothing below it is the removal's to touch any
    /// more (see the module docs).
    ///
    /// Asked, unless the backend pins its folders (see
    /// [`Backend::pins_folders`]), before an entry of the last directory is
    /// deleted, before that directory is listed again, and (for the
    /// directories above it) before it is removed. It costs one look per
    /// level of the chain (see [`Self::in_place`]); that cost is the price
    /// of the guarantee where nothing pins the folders, since any level may
    /// have been moved on its own, and only a look in the directory above it
    /// can tell.
    fn require_in_place<'f>(
        &self,
        parent: &'f B::Dir,
        chain: impl IntoIterator<Item = &'f Frame<B::Dir>>,
    ) -> Result<()> {
        self.parent_in_place()?;
        let mut container = parent;
        for frame in chain {
            if !self.in_place(container, &frame.name, &frame.meta, &frame.relative)? {
                return Err(self.moved(&frame.relative));
            }
            container = &frame.dir;
        }
        Ok(())
    }

    /// Requires the parent of the target to lie where the removal located
    /// it (see [`Place`] and the module docs): what its path names now must
    /// be a directory with its identity, or the removal stops with
    /// [`MOVED`], naming the parent; nothing to do for a backend that pins
    /// its folders. One look by path, which follows every folder above the
    /// parent: any of them moved (into a Trash, say) makes the path name
    /// another directory, or none (findings WALK-5 and TP9 of the final
    /// review of the Windows engines).
    pub(super) fn parent_in_place(&self) -> Result<()> {
        // Asked only where the backend does not pin its folders, so there
        // is always a place to look at; were there none, nothing would be.
        self.place
            .as_ref()
            .map_or(Ok(()), |place| self.place_holds(place))
    }

    /// The look of [`Self::parent_in_place`] at the place `place`.
    fn place_holds(&self, place: &Place) -> Result<()> {
        let moved = || JetsamError::Io {
            path: place.shown.clone(),
            source: io::Error::other(self.moved_words()),
        };
        match self.backend.stat_path(&place.path) {
            Ok(now)
                if now.kind == FileKind::Directory && !now.identity().differs(place.identity) =>
            {
                Ok(())
            }
            Ok(_) => Err(moved()),
            Err(cause)
                if matches!(
                    cause.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                Err(moved())
            }
            Err(cause) => Err(JetsamError::Io {
                path: place.shown.clone(),
                source: cause,
            }),
        }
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

    /// Lists the directory of `frame` again before its next describer is
    /// removed. If only describers are left, the frame is marked gated, and
    /// that describer goes (the walk keeps its own order of the entries, so
    /// that a describer it could not remove, one that another program is
    /// deleting, never brings the walk back to it); if anything else
    /// arrived meanwhile, the entries are replaced by the fresh listing and
    /// the newcomers are dealt with first (a bounded number of times), the
    /// describers waiting for the next look.
    ///
    /// Unless the backend pins its folders, the directory, and every one
    /// above it (`above`, from the target down, the first held by
    /// `parent`), is looked at first, and must still be where the removal
    /// found it: a directory that has left its place is never listed again,
    /// and the removal stops (see the module docs).
    fn gate(
        &self,
        parent: &B::Dir,
        above: &[Frame<B::Dir>],
        frame: &mut Frame<B::Dir>,
    ) -> Result<()> {
        let shown = self.shown(&frame.relative);
        if !self.backend.pins_folders() {
            self.require_in_place(parent, above.iter().chain(iter::once(&*frame)))?;
        }
        let entries = self
            .list_ordered(&frame.dir, Phase::Remove, false)
            .map_err(|source| JetsamError::Io {
                path: shown.clone(),
                source,
            })?;
        if entries
            .iter()
            .all(|name| group(name.as_encoded_bytes(), self.judge.host) == Group::Describer)
        {
            frame.gated = true;
            return Ok(());
        }
        if frame.relists >= MAX_RELISTS {
            return Err(JetsamError::Io {
                path: shown,
                source: io::Error::other("entries kept arriving in it while it was being removed"),
            });
        }
        frame.relists += 1;
        frame.entries = entries;
        frame.next = 0;
        frame.names = RefCell::default();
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
        // A folder on the list of reboot operations of Windows is never
        // removed, as a listed file is not (review 2, item 5).
        if self.held_for_restart(frame, name, &meta) {
            return refuse(NonJunkReason::PendingReboot);
        }
        // Inside a junk directory every subdirectory is junk too, whatever it
        // is called (the owner's decision of 2nd December 2026: a junk
        // folder goes whole). Elsewhere the one judgement of folder names
        // decides: a folder unsafe by any spelling of its name, or by a
        // directory pattern, is refused before the test for a recursive
        // removal, so the refusal names its rule with or without one; an
        // unlisted directory is entered only by a recursive removal.
        let junk = frame.junk
            || match classify_directory_bytes(name.as_encoded_bytes(), self.judge.host) {
                NameVerdict::Junk(_) | NameVerdict::Describer(_) => true,
                NameVerdict::Unsafe(rule) => return refuse(NonJunkReason::Unsafe(rule)),
                _ if !self.judge.options.is_recursive() => {
                    return refuse(NonJunkReason::Subdirectory);
                }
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
            Err(cause) => return Err(opening_error(shown, cause)),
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
        // A folder of the operating system or of installed software, by its
        // identity, is never entered, and a tree that holds one is not
        // removed (decision S2; see system_folders).
        if let Some(folder) = self.protected.holding(opened.identity()) {
            return Err(io_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                system_folders::folder_words(&folder.shown),
            )));
        }
        // Nor is a folder of a share that a target may not be reached
        // through, as a FUSE client shows it (see system_folders).
        if let Some(words) = self
            .protected
            .entered(&self.at.join(&relative), opened.identity())
        {
            return Err(io_error(io::Error::new(io::ErrorKind::InvalidInput, words)));
        }
        let meta = opened;
        // Its own data streams, in both phases: in the check, so that the
        // refusal comes before anything is removed, and again on entering it
        // in the removal, so that a stream added since stops the removal
        // before the directory is emptied.
        self.refuse_streams(&child, &relative)?;
        let entries = self.list_ordered(&child, phase, junk).map_err(&io_error)?;
        // Nor is the root of an installation of Windows, told by its entries
        // (see system_folders).
        if self.protected.installations && holds_windows(self.backend, &child, &entries) {
            return Err(io_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                system_folders::installation_words(&self.at.join(&relative)),
            )));
        }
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
            names: RefCell::default(),
        }))
    }

    /// Whether the directory `name`, walked with the status `meta` and found
    /// at `relative` in the tree, still holds its name in `container`, the
    /// last directory of `above` (or `parent`), every directory of `above`
    /// being required in its place first (see [`Self::require_in_place`]).
    ///
    /// Asked of a frame whose handle may already have been given up (see
    /// [`Self::finish`]), so it takes the frame's parts, not the frame.
    fn frame_in_place(
        &self,
        parent: &B::Dir,
        above: &[Frame<B::Dir>],
        name: &OsStr,
        meta: &Meta,
        relative: &Path,
    ) -> Result<bool> {
        self.require_in_place(parent, above)?;
        let container = above.last().map_or(parent, |below| &below.dir);
        self.in_place(container, name, meta, relative)
    }

    /// Opens the directory `name` of `container` again, to list it anew
    /// after its removal was refused as not empty, its own handle having
    /// been given up for that removal (see [`Self::finish`]).
    ///
    /// What the name opens must be the directory that was walked: a
    /// directory with the identity of `meta`, its status when it was first
    /// opened. Anything else under the name, or nothing at all, means that
    /// it left its place after its removal was refused, and the removal
    /// stops ([`MOVED`]): a handle opened on a newcomer would have the
    /// newcomer's contents judged as the walked directory's. A failure to
    /// open it is reported as any other opening's (see [`opening_error`]).
    fn reopen(
        &self,
        container: &B::Dir,
        name: &OsStr,
        meta: &Meta,
        relative: &Path,
    ) -> Result<B::Dir> {
        let child = match self.backend.open_dir_at(container, name) {
            Ok(child) => child,
            Err(cause)
                if matches!(
                    cause.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Err(self.moved(relative));
            }
            Err(cause) => return Err(opening_error(self.shown(relative), cause)),
        };
        let opened = self
            .backend
            .stat_dir(&child)
            .map_err(|source| JetsamError::Io {
                path: self.shown(relative),
                source,
            })?;
        if opened.identity().differs(meta.identity()) {
            return Err(self.moved(relative));
        }
        Ok(child)
    }

    /// Removes the directory of `frame`, whose entries are all dealt with,
    /// from the directory that holds it: the last of `above` (the frames
    /// from the target down), or `parent` for the target itself. Returns
    /// the frame, listed again, if something appeared in the directory
    /// meanwhile.
    ///
    /// Unless the backend pins its folders, the directories above it must
    /// still be where the removal found them, and so must the directory
    /// itself, before it is removed and again before it is listed anew (see
    /// the module docs); anything else stops the removal. A directory whose
    /// own name nothing holds any more when it is to be removed is done
    /// with, and not counted: someone else removed it, or took it away. It
    /// must not carry named data streams either.
    ///
    /// Its own handle is given up just before its removal, on every
    /// backend: a backend that pins its folders holds each through a handle
    /// that shares no deletion, which its own deletion would meet. Should
    /// the removal be refused as not empty, the directory is opened again by
    /// name, and must be the very directory walked (see [`Self::reopen`]).
    fn finish(
        &self,
        parent: &B::Dir,
        above: &[Frame<B::Dir>],
        mut frame: Frame<B::Dir>,
        outcome: &mut RemoveOutcome,
    ) -> Result<Option<Frame<B::Dir>>> {
        let pins = self.backend.pins_folders();
        // Removed (or taken away) by someone else meanwhile: nothing to do.
        if !pins
            && !self.frame_in_place(parent, above, &frame.name, &frame.meta, &frame.relative)?
        {
            return Ok(None);
        }
        self.refuse_streams(&frame.dir, &frame.relative)?;
        // The directory's own handle goes now: the deletion opens the name
        // afresh, and on a backend that pins its folders it would otherwise
        // meet this handle's sharing. The deletion then holds the name to
        // the identity of the directory walked, so a directory moved away in
        // this instant, and another put in its place, is never deleted.
        drop(frame.dir);
        let container = above.last().map_or(parent, |below| &below.dir);
        match self
            .backend
            .rmdir_at(container, &frame.name, frame.meta.identity())
        {
            Ok(()) => {
                outcome.directories_removed += 1;
                Ok(None)
            }
            // Removed by someone else meanwhile, or (Windows, where the
            // deletion takes effect only once every handle has closed)
            // marked and still held by another program: nothing more to do,
            // and not counted (the folder above it then cannot go, which
            // stops the removal there).
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(None),
            // Not empty: something arrived after the listing. List again and
            // let the loop deal with the newcomers like any other entry, but
            // only a directory still in its place, below directories still
            // in theirs: "not empty" may describe a newcomer put under the
            // name of one moved away, whose contents would then be judged as
            // the walked directory's.
            Err(cause) if is_not_empty(&cause) && frame.relists < MAX_RELISTS => {
                if !pins
                    && !self.frame_in_place(
                        parent,
                        above,
                        &frame.name,
                        &frame.meta,
                        &frame.relative,
                    )?
                {
                    return Err(self.moved(&frame.relative));
                }
                frame.dir = self.reopen(container, &frame.name, &frame.meta, &frame.relative)?;
                frame.entries = self
                    .list_ordered(&frame.dir, Phase::Remove, frame.junk)
                    .map_err(|source| JetsamError::Io {
                        path: self.shown(&frame.relative),
                        source,
                    })?;
                frame.next = 0;
                frame.relists += 1;
                frame.names = RefCell::default();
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
            names: RefCell::default(),
        }];
        // Each turn takes the deepest open directory and either deals with
        // its next entry or, when it has none left, removes it. An explicit
        // stack rather than recursion keeps a deep tree off the call stack.
        while let Some(mut frame) = stack.pop() {
            // Told to stop (a signal to the program): between two entries,
            // every removal made counted.
            if (self.stop)() {
                let stopped = JetsamError::Io {
                    path: self.shown(Path::new("")),
                    source: io::Error::new(io::ErrorKind::Interrupted, STOPPED),
                };
                return Err(Self::interrupted(phase, stopped, outcome));
            }
            let step = if let Some(name) = frame.entries.get(frame.next).cloned() {
                // Before each describer of a directory is removed, the
                // directory is listed again (see the module docs), as seen
                // from the directory below it on the stack (or the parent of
                // the target), which holds it.
                let describer = phase == Phase::Remove
                    && !frame.junk
                    && group(name.as_encoded_bytes(), self.judge.host) == Group::Describer;
                if describer && !frame.gated {
                    if let Err(error) = self.gate(parent, &stack, &mut frame) {
                        return Err(Self::interrupted(phase, error, outcome));
                    }
                    stack.push(frame);
                    continue;
                }
                // The look holds for this describer alone: the next waits
                // for a fresh one, however long this one takes to go (a
                // describer folder is emptied entry by entry; finding
                // WALK-2 of the final review of the Windows engines).
                if describer {
                    frame.gated = false;
                }
                frame.next += 1;
                // The chain that holds the entry: the frames below on the
                // stack, from the target down, and this one.
                let chain = Chain {
                    parent,
                    above: &stack,
                    frame: &frame,
                };
                let visited = self.visit(&chain, &name, phase, &mut outcome);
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
                // The directories below on the stack, from the target down
                // (and the parent of the target), are those that hold this
                // directory.
                self.finish(parent, &stack, frame, &mut outcome)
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
/// an unsafe folder, and, for a backend that does not pin its folders, at
/// which it looks for the parent before every deletion (see [`Place`]).
///
/// That decision must be taken on the very directory that was opened and
/// will be walked from, never on a second resolution of the path given: a
/// link on the way, swapped by someone who may write to a folder above the
/// target, a path longer than 260 characters that a canonicalisation cannot
/// follow, or an 8.3 short name (`TRASHE~1`) would otherwise let a removal
/// run inside a Trash or a recycle bin (finding RA5 of the review of the
/// Windows engines). So the path is read back from the open handle itself
/// ([`Backend::dir_path`]), links and short names resolved by the system;
/// for a backend that does not pin its folders, it must then name the very
/// directory opened (its status, by that path, must have its identity), so
/// that the looks that follow ask about the parent and nothing else. Where
/// the platform gives no such path, or that path does not name the parent
/// (a path that `/proc` reads back for a folder in another mount namespace,
/// say), the parent's canonical path is taken instead, and its status, read
/// after the open, must have the very identity of the directory opened (a
/// swap in either direction shows as another identity, refused with
/// [`MOVED`]; what no two looks can see is a swap and a swap back between
/// them). If neither can be had, the removal is refused ([`UNLOCATED`], or,
/// on macOS, for a parent too deep for the system to report its path, in
/// the words of [`TOO_LONG`]: see [`unlocated`]): the path given is never
/// trusted in their place. The Python package
/// decides the same way at the same points (finding WALK-7 of the final
/// review of the Windows engines).
pub(super) fn located<B: Backend>(
    backend: &B,
    path: &Path,
    target: &Target,
    parent: &B::Dir,
    parent_meta: &Meta,
) -> Result<PathBuf> {
    let names_parent = |candidate: &Path| {
        backend.stat_path(candidate).is_ok_and(|found| {
            found.kind == FileKind::Directory && !parent_meta.identity().differs(found.identity())
        })
    };
    if let Some(opened) = backend.dir_path(parent)
        && (backend.pins_folders() || names_parent(&opened))
    {
        return Ok(opened);
    }
    let refused = |reason: &str| JetsamError::Io {
        path: path.to_path_buf(),
        source: io::Error::other(reason.to_owned()),
    };
    let canonical = fs::canonicalize(&target.parent)
        .map_err(|cause| unlocated(path, &cause, cfg!(target_vendor = "apple")))?;
    let found = backend
        .stat_path(&canonical)
        .map_err(|_| refused(UNLOCATED))?;
    if parent_meta.identity().differs(found.identity()) {
        return Err(refused(MOVED));
    }
    Ok(canonical)
}

/// The refusal of the target at `path` whose parent could not be made
/// canonical (`cause`): on macOS (`apple`), for a parent too deep for the
/// system to report its path (`ERANGE`, which `realpath` gives for a parent
/// reached from a current folder that lies that deep, or `ENAMETOOLONG`),
/// in the words of [`TOO_LONG`], of the kind
/// [`InvalidFilename`](io::ErrorKind::InvalidFilename), as the Python
/// package says it, with `errno` `ENAMETOOLONG` (the second review of 0.4.0:
/// it was refused in the words of [`UNLOCATED`], which hid why); any other
/// failure, and any failure elsewhere, in the words of [`UNLOCATED`]. Pure,
/// so that it is tested on every platform.
fn unlocated(path: &Path, cause: &io::Error, apple: bool) -> JetsamError {
    let too_long = apple
        && (cause.raw_os_error() == Some(ERANGE) || cause.kind() == io::ErrorKind::InvalidFilename);
    let source = if too_long {
        io::Error::new(io::ErrorKind::InvalidFilename, TOO_LONG)
    } else {
        io::Error::other(UNLOCATED)
    };
    JetsamError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The parent of the target, opened, with what the walk knows of it.
pub(super) struct Opened<D> {
    /// The parent, open.
    pub(super) parent: D,
    /// Its metadata, read from what was opened.
    pub(super) parent_meta: Meta,
    /// Where it lies (see [`located`]).
    pub(super) location: PathBuf,
    /// The metadata of the target, read in the parent without following it.
    pub(super) root_meta: Meta,
}

/// Opens the parent of the target, and reads the metadata of the parent
/// and of the target, refusing a target that is not a directory, that is
/// listed as an unsafe directory, that lies inside one, or, unless
/// `mounted` allows it, that is a mount point (a removal refuses one,
/// whose `rmdir` would fail after its contents were gone; a cleaning,
/// which never removes its target, cleans the root of a mounted volume).
pub(super) fn open_target<B: Backend>(
    backend: &B,
    path: &Path,
    target: &Target,
    mounted: bool,
) -> Result<Opened<B::Dir>> {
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
            _ => opening_error(target.parent.clone(), cause),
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
    // even when it is the target itself, however its name is spelled: by
    // the one judgement of folder names (an exact rule, else an unsafe name
    // in any ASCII case, else an unsafe directory pattern), which a folder
    // met inside the tree is judged by too, and by its identity, which
    // catches what no comparison of names can foresee.
    if let Some(rule) = unsafe_directory_rule(target.name.as_encoded_bytes())
        .or_else(|| unsafe_by_identity(backend, &parent, &root_meta))
    {
        return Err(JetsamError::ContainsNonJunk {
            path: path.to_path_buf(),
            reason: NonJunkReason::Unsafe(rule),
        });
    }
    // Nor is anything inside one: the folders of a volume's Trash hold
    // files that people may still restore. The path of the very directory
    // opened decides (see located), each of its names judged as a folder
    // met inside a tree is.
    let enclosing = ancestors
        .components()
        .find_map(|component| match component {
            Component::Normal(name) => unsafe_directory_rule(name.as_encoded_bytes()),
            _ => None,
        });
    if let Some(rule) = enclosing {
        return Err(JetsamError::ContainsNonJunk {
            path: path.to_path_buf(),
            reason: NonJunkReason::InsideUnsafe(rule),
        });
    }
    // A target on another device than its parent is a mount point: rmdir
    // would fail (EBUSY) after its contents were gone, so a removal refuses
    // it before anything is touched.
    if !mounted && differ(parent_meta.device, root_meta.device) {
        return Err(JetsamError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::ResourceBusy,
                "it is the mount point of another file system",
            ),
        });
    }
    Ok(Opened {
        parent,
        parent_meta,
        location: ancestors,
        root_meta,
    })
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
            _ => opening_error(path.to_path_buf(), cause),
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

/// Checks the tree at `path` and, if `remove` is set, removes it, as
/// `judge` judges (whether the removal is recursive, whether overridable
/// unsafe files count as junk, and the platform it judges for), with the
/// list of reboot operations of this system, read once (see
/// `crate::pending`: one that cannot be read makes ages be reckoned by the
/// newest of a file's times).
pub(crate) fn run<B: Backend>(
    backend: &B,
    path: &Path,
    judge: Judge,
    remove: bool,
) -> Result<RemoveOutcome> {
    run_stopping(backend, path, judge, remove, NEVER)
}

/// [`run`], stopping between two entries once `stop` says so (the
/// programs' flag, set by a signal): a removal stopped part-way is
/// [`JetsamError::Incomplete`], its source the error of [`STOPPED`].
pub(crate) fn run_stopping<B: Backend>(
    backend: &B,
    path: &Path,
    judge: Judge,
    remove: bool,
    stop: Stop<'_>,
) -> Result<RemoveOutcome> {
    let (pending, age_by) = crate::pending::prepare(backend, crate::pending::read_here);
    let judge = judge.reckoning(age_by);
    run_guarded(
        backend,
        path,
        judge,
        remove,
        pending,
        &Protected::here(),
        stop,
    )
}

/// [`run`], with the list of reboot operations `pending` given (the tests
/// give their own).
#[cfg(test)]
pub(crate) fn run_listed<B: Backend>(
    backend: &B,
    path: &Path,
    judge: Judge,
    remove: bool,
    pending: Pending,
) -> Result<RemoveOutcome> {
    run_guarded(
        backend,
        path,
        judge,
        remove,
        pending,
        &Protected::here(),
        NEVER,
    )
}

/// [`run`], but for a target reached through a share of this computer,
/// which it lets through, with the folders of this system all the same: the
/// tests that stage the network engine of Windows through the loopback
/// share (`\\localhost\C$`), which a removal refuses of itself (the second
/// review of 0.4.0; see `system_folders`).
#[cfg(all(test, windows))]
pub(crate) fn run_through_shares<B: Backend>(
    backend: &B,
    path: &Path,
    judge: Judge,
    remove: bool,
) -> Result<RemoveOutcome> {
    let (pending, age_by) = crate::pending::prepare(backend, crate::pending::read_here);
    let protected = Protected {
        shares: system_folders::Shares::default(),
        ..Protected::here()
    };
    run_guarded(
        backend,
        path,
        judge.reckoning(age_by),
        remove,
        pending,
        &protected,
        NEVER,
    )
}

/// [`run`], with the list of reboot operations `pending` and the folders of
/// the system `protected` given (the tests give their own), stopping
/// between two entries once `stop` says so: a target that is, or lies
/// inside, one of the folders is refused, and a tree that holds one is not
/// removed (decision S2; see `system_folders`).
pub(crate) fn run_guarded<B: Backend>(
    backend: &B,
    path: &Path,
    judge: Judge,
    remove: bool,
    pending: Pending,
    protected: &Protected,
    stop: Stop<'_>,
) -> Result<RemoveOutcome> {
    // Find and open the target; every refusal here happens before anything
    // in the tree has been looked at, let alone changed.
    let target = resolve(path)?;
    let Opened {
        parent,
        parent_meta,
        location,
        root_meta,
    } = open_target(backend, path, &target, false)?;
    // A folder of the operating system or of installed software, or one
    // inside it (decision S2), first, as the Python package refuses it: its
    // refusal says more of what the target is.
    protected.refuse(
        path,
        &location.join(&target.name),
        root_meta.identity(),
        system_folders::examine,
    )?;
    // A target on the list of reboot operations of Windows is never removed,
    // as a folder in the tree is not (review 2, item 5). Where its identity
    // does not settle it, its final path is compared: the name given may be
    // an 8.3 short name, or another spelling, of the name the list holds
    // (see crate::pending). Where no final path can be had, it cannot be
    // told, and `Pending::holds` fails closed.
    if pending.holds(root_meta.identity(), || {
        fs::canonicalize(location.join(&target.name)).ok()
    }) {
        return Err(JetsamError::ContainsNonJunk {
            path: path.to_path_buf(),
            reason: NonJunkReason::PendingReboot,
        });
    }
    let walk = Walk {
        backend,
        display: path,
        judge,
        euid: backend.effective_uid(),
        at: location.join(&target.name),
        // A backend that does not pin its folders looks at the parent, by
        // the path at which it was located, with the rest of the chain.
        place: (!backend.pins_folders()).then(|| Place {
            path: location,
            identity: parent_meta.identity(),
            shown: target.parent.clone(),
        }),
        pending,
        cleaning: false,
        protected,
        stop,
    };

    // Phase 1: the target itself must be removable from its parent, and
    // then the whole tree is checked. The flags come first: a parent marked
    // immutable is reported as such, in the words of the Python package,
    // rather than as the bare refusal of the access check that it causes
    // (finding WALK-8 of the final review of the Windows engines: EPERM
    // here, EACCES there).
    if let Some(reason) = removal_blocker(&parent_meta, &root_meta, walk.euid) {
        return Err(blocked(path.to_path_buf(), reason));
    }
    backend
        .check_writable(&parent)
        .map_err(|cause| JetsamError::Io {
            path: target.parent.clone(),
            source: cause,
        })?;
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

    /// A path that cannot be made canonical because it lies deeper than
    /// macOS can report is refused in words of its own on macOS, and only
    /// there; any other failure is as it came.
    #[test]
    fn paths_too_long_for_macos_are_said_so() {
        let too_large = || io::Error::from_raw_os_error(ERANGE);
        let said = canonical_error(too_large(), true);
        assert_eq!(said.kind(), io::ErrorKind::InvalidFilename);
        assert_eq!(said.to_string(), TOO_LONG);
        assert_eq!(
            canonical_error(too_large(), false).raw_os_error(),
            Some(ERANGE)
        );
        let denied = canonical_error(io::Error::from(io::ErrorKind::PermissionDenied), true);
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
    }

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
    /// own reason: a denial (an access control list of macOS), and every
    /// refusal that a backend says why it foresees (Windows), with the words
    /// and the kind it carries. An answer the system cannot give (the entry
    /// has gone, the question is not supported, a busy device of Unix) is no
    /// refusal. Linux never refuses beforehand, so this is tested directly.
    #[test]
    fn only_refusals_are_predicted() {
        use crate::remove_empty::backend::{IN_USE, LOADED, refused};
        let path = Path::new("d/x.temp");
        assert!(deletion_denied(path, Ok(())).is_ok());
        for unanswered in [
            io::Error::from(io::ErrorKind::NotFound),
            io::Error::from(io::ErrorKind::Unsupported),
            io::Error::from(io::ErrorKind::ResourceBusy),
        ] {
            assert!(deletion_denied(path, Err(unanswered)).is_ok());
        }
        for (cause, kind, reason) in [
            (
                io::Error::from(io::ErrorKind::PermissionDenied),
                io::ErrorKind::PermissionDenied,
                "the system denies its deletion (an access control list, for example)",
            ),
            (
                refused(io::ErrorKind::ResourceBusy, IN_USE),
                io::ErrorKind::ResourceBusy,
                "another program holds it open in a way that the removal cannot share (a console's current folder, for example)",
            ),
            (
                refused(io::ErrorKind::ExecutableFileBusy, LOADED),
                io::ErrorKind::ExecutableFileBusy,
                "a running program has it loaded",
            ),
        ] {
            let refused = deletion_denied(path, Err(cause)).expect_err("a refusal");
            assert!(
                matches!(&refused, JetsamError::Io { path: shown, source }
                    if shown == path && source.kind() == kind && source.to_string() == reason),
                "{refused:?}"
            );
        }
    }

    /// A folder that a backend could not open says why: the refusal that
    /// the backend foresaw (another program's handle on a folder it pins),
    /// in its own words; anything else, a busy device of Unix included, as
    /// it came (finding WALK-9 of the final review of the Windows engines).
    #[test]
    fn openings_report_what_they_meet() {
        use crate::remove_empty::backend::{IN_USE, refused};
        let held = opening_error(
            PathBuf::from("d"),
            refused(io::ErrorKind::ResourceBusy, IN_USE),
        );
        assert!(
            matches!(&held, JetsamError::Io { source, .. } if source.to_string() == IN_USE),
            "{held:?}"
        );
        let busy = opening_error(PathBuf::from("d"), io::Error::from_raw_os_error(16));
        assert!(
            matches!(&busy, JetsamError::Io { source, .. } if source.raw_os_error() == Some(16)),
            "{busy:?}"
        );
    }

    /// The paths that Windows takes exactly, name for name: the verbatim
    /// form and the form of the NT object namespace (findings RW-4, WALK-10
    /// and TP10 of the final review of the Windows engines); nothing else.
    #[test]
    fn exact_paths_are_told_apart() {
        for exactly in [
            r"\\?\C:\x\album.",
            r"\??\C:\x\album",
            r"\\?\UNC\server\share\x",
        ] {
            assert!(exact(exactly.as_bytes()), "{exactly}");
        }
        for normalised in [
            r"C:\x\album.",
            r"\\server\share\x",
            r"\\.\C:\x",
            r"x\album",
            r"\?\x",
        ] {
            assert!(!exact(normalised.as_bytes()), "{normalised}");
        }
    }

    /// A path goes through its last name when it ends in a separator, or in
    /// a separator and a `.`; not when it ends in a name, in `..`, or in a
    /// `.` that ends a name.
    #[test]
    fn paths_that_go_through_their_last_name() {
        for through in [&b"link/"[..], b"a/link/.", b"/", b"link//"] {
            assert!(goes_through(through), "{through:?}");
        }
        for not in [&b"link"[..], b"a/..", b"a.", b"", b"."] {
            assert!(!goes_through(not), "{not:?}");
        }
    }

    /// A link given with a trailing separator, or with `/.`: a removal takes
    /// the link itself, as without one, and refuses it as a link, removing
    /// nothing (the owner's decision of 2nd December 2026, fail safe: it
    /// would otherwise remove the directory that the link leads to, and
    /// leave the link dangling); a cleaning, which removes no folder, cleans
    /// the directory that it leads to, as POSIX resolves it, and leaves the
    /// link (a minor finding of the hostile review of 0.4.0). Without the
    /// separator both refuse the link.
    #[cfg(unix)]
    #[test]
    fn links_given_with_a_trailing_separator() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let real = dir.path().join("real");
        fs::create_dir(&real).expect("create a folder");
        fs::write(real.join("a.temp"), b"").expect("create a file");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("create a link");
        let canonical = fs::canonicalize(&real).expect("canonical");
        let options = crate::Options::new();
        for given in ["link/", "link/.", "link//", "link"] {
            let path = dir.path().join(given);
            // The removal: the link, refused, in both phases.
            let target = resolve(&path).expect("resolves");
            assert_eq!(target.name, OsString::from("link"), "{given}");
            for refused in [
                crate::check_removable(&path, &options),
                crate::remove_empty_dir(&path, &options),
            ] {
                assert!(
                    matches!(&refused, Err(JetsamError::NotADirectory { kind, .. })
                        if *kind == FileKind::Symlink),
                    "{given}: {refused:?}"
                );
            }
            assert!(link.is_symlink() && real.join("a.temp").exists(), "{given}");
            // The cleaning: the directory the link leads to, with a
            // separator; the link, refused, without one.
            let cleaned = resolve_target(&path, Trailing::Directory).expect("resolves");
            if given == "link" {
                assert_eq!(cleaned, Ok(target));
            } else {
                let cleaned = cleaned.expect("a directory with a parent");
                assert_eq!(cleaned.parent.join(&cleaned.name), canonical, "{given}");
            }
        }
        assert!(matches!(
            crate::check_clean(&link, &options),
            Err(JetsamError::NotADirectory { .. })
        ));
        let through = dir.path().join("link/");
        let cleaned = crate::clean_dir(&through, &options).expect("cleaned");
        assert_eq!(cleaned.removed, [through.join("a.temp")]);
        assert!(link.is_symlink() && real.is_dir());
        // A dangling link leads nowhere: the removal refuses the link, and
        // the cleaning finds nothing.
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("missing"), &dangling).expect("a link");
        let given = dir.path().join("dangling/");
        assert_eq!(
            resolve(&given).expect("resolves").name,
            OsString::from("dangling")
        );
        assert!(matches!(
            resolve_target(&given, Trailing::Directory),
            Err(JetsamError::NotFound(_))
        ));
    }

    /// A path refused as not a directory whose last name leads to a file is
    /// not a directory, of that file's kind; one that leads to a directory,
    /// to nothing, or that the system refused otherwise, is as it was: on
    /// every platform, with the status of a real file and folder.
    #[test]
    fn paths_that_lead_to_files_are_not_directories() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let file = dir.path().join("f");
        fs::write(&file, b"").expect("create a file");
        let not_a_directory = || io::Error::from(io::ErrorKind::NotADirectory);
        let given = dir.path().join("link/");
        assert!(matches!(
            path_error(&given, not_a_directory(), Some(fs::metadata(&file))),
            JetsamError::NotADirectory {
                kind: FileKind::RegularFile,
                ..
            }
        ));
        // Some releases of macOS answer ENOENT for the path with the separator.
        assert!(matches!(
            path_error(
                &given,
                io::Error::from(io::ErrorKind::NotFound),
                Some(fs::metadata(&file))
            ),
            JetsamError::NotADirectory {
                kind: FileKind::RegularFile,
                ..
            }
        ));
        for led_to in [
            Some(fs::metadata(dir.path())),
            Some(fs::metadata(dir.path().join("missing"))),
            None,
        ] {
            assert!(matches!(
                path_error(&given, not_a_directory(), led_to),
                JetsamError::NotFound(_)
            ));
        }
        assert!(matches!(
            path_error(
                &given,
                io::Error::from(io::ErrorKind::PermissionDenied),
                Some(fs::metadata(&file))
            ),
            JetsamError::Io { .. }
        ));
    }

    /// A link to a file given to a cleaning with a trailing separator, or
    /// with `/.`, is not a directory, as the link itself is (`not a
    /// directory: 'link/' is a regular file`), never "not found". Releases
    /// of macOS differ in what they answer for the path with the separator
    /// (`ENOTDIR`, `ENOENT`, or the file itself, the separator let go): the
    /// target is then refused, as not a directory, where it is resolved, or
    /// once it is examined, but never as not found.
    #[cfg(unix)]
    #[test]
    fn links_to_files_given_with_a_trailing_separator_are_not_directories() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let file = dir.path().join("f");
        fs::write(&file, b"").expect("create a file");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).expect("create a link");
        for given in ["link/", "link/."] {
            let path = dir.path().join(given);
            let resolved = resolve_target(&path, Trailing::Directory);
            assert!(
                matches!(
                    &resolved,
                    Err(JetsamError::NotADirectory {
                        kind: FileKind::RegularFile,
                        ..
                    }) | Ok(Ok(_))
                ),
                "{given}: {resolved:?}"
            );
            assert!(
                matches!(
                    crate::check_clean(&path, &crate::Options::new()),
                    Err(JetsamError::NotADirectory {
                        kind: FileKind::RegularFile,
                        ..
                    })
                ),
                "{given}"
            );
        }
    }

    /// A parent that cannot be made canonical is refused in the words of
    /// [`UNLOCATED`], but on macOS one too deep for the system to report its
    /// path (`ERANGE` or `ENAMETOOLONG`), which is said so, in the words of
    /// [`TOO_LONG`] (the second review of 0.4.0), on every platform.
    #[test]
    fn parents_too_deep_for_macos_are_said_so() {
        let path = Path::new("t");
        let range = io::Error::from_raw_os_error(ERANGE);
        let long = io::Error::from(io::ErrorKind::InvalidFilename);
        let other = io::Error::from(io::ErrorKind::PermissionDenied);
        for cause in [&range, &long] {
            assert!(matches!(
                unlocated(path, cause, true),
                JetsamError::Io { path, source }
                    if path == Path::new("t")
                        && source.kind() == io::ErrorKind::InvalidFilename
                        && source.to_string() == TOO_LONG
            ));
            assert!(matches!(
                unlocated(path, cause, false),
                JetsamError::Io { source, .. } if source.to_string() == UNLOCATED
            ));
        }
        assert!(matches!(
            unlocated(path, &other, true),
            JetsamError::Io { source, .. } if source.to_string() == UNLOCATED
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
}
