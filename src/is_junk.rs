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
//! junk, and no rule leaves it unlisted. Two kinds of safe rule make junk
//! conditional, which the name alone cannot settle:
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
//! apply the option.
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

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use crate::data::{self, Platform, Rule};
use crate::error::{JetsamError, Result};
use crate::matching::{extension, glob_matches, glob_matches_ignoring_ascii_case};
use crate::options::Options;

/// The verdict on a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
}

impl NameVerdict {
    /// The verdict that a rule gives on its own, judged for `host`, the
    /// platform the judgement is made for: a companion or a describer whose
    /// protection applies on another platform alone is plain junk (see
    /// [`protected_here`]).
    const fn of_rule(rule: &'static Rule, host: Option<Platform>) -> Self {
        if !rule.safe {
            Self::Unsafe(rule)
        } else if !protected_here(rule, host) {
            Self::Junk(rule)
        } else if rule.companion {
            Self::Companion(rule)
        } else if rule.describer {
            Self::Describer(rule)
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
            Self::Junk(rule)
            | Self::Unsafe(rule)
            | Self::Companion(rule)
            | Self::Describer(rule) => Some(rule),
            Self::Unlisted => None,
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

/// How names are judged: the options of the caller, and the platform the
/// judgement is made for.
///
/// The platform is an input of its own, so that the judgement of every
/// platform (macOS, where `.DS_Store` and `._NAME` are protected, and every
/// other, where they are plain junk) is tested on every platform; only the
/// public functions make a judge for the platform jetsam runs on
/// ([`Judge::here`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Judge {
    /// The options of the caller (only `allow_unsafe` changes a verdict).
    pub(crate) options: Options,
    /// The platform the judgement is made for, as the data names platforms
    /// (`None` for one that no rule can name).
    pub(crate) host: Option<Platform>,
}

impl Judge {
    /// The judgement of the public functions: the caller's options, on the
    /// platform that jetsam runs on.
    pub(crate) const fn here(options: Options) -> Self {
        Self {
            options,
            host: Platform::current(),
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

/// Of the rules that match a file name (`exact`, its exact file-name rule;
/// `patterns`, the patterns that match it, in the order of the data;
/// `extension`, the rule of its extension), the unsafe rule that refuses
/// it even under the unsafe option: the first that is not overridable.
///
/// An exact file name decides alone: its own rule refuses the name if it
/// is unsafe and not overridable, and nothing else is looked at. Otherwise
/// every unsafe pattern and the unsafe extension must be overridable for
/// the name to count as junk under the option (fail closed); the first
/// that is not, the patterns before the extension as the classification
/// takes them, is the one that refuses. `None` when no rule refuses. A
/// pure function of the rules given, so that every case, those that the
/// shipped data cannot stage included, is tested.
fn refusing_among<'r>(
    exact: Option<&'r Rule>,
    patterns: impl IntoIterator<Item = &'r Rule>,
    extension: Option<&'r Rule>,
) -> Option<&'r Rule> {
    if let Some(rule) = exact {
        return (!rule.safe && !rule.overridable).then_some(rule);
    }
    patterns
        .into_iter()
        .chain(extension)
        .find(|rule| !rule.safe && !rule.overridable)
}

/// The unsafe rule that refuses the file name `name` (the bytes the
/// operating system stores) even under the unsafe option, if one does:
/// [`refusing_among`] over the rules of the data that match the name.
///
/// Asked only of a name whose verdict is [`Unsafe`](NameVerdict::Unsafe):
/// at least one unsafe rule matches it, so `None` means that every one is
/// overridable.
fn refusing_rule(name: &[u8]) -> Option<&'static Rule> {
    refusing_among(
        data::find_filename_bytes(name),
        data::patterns()
            .iter()
            .filter(|rule| glob_matches(rule.key.as_bytes(), name)),
        extension(name).and_then(data::find_extension_bytes),
    )
}

/// Classifies a file name given as the bytes the operating system stores,
/// as `judge` judges: [`classify_bytes`] for its platform, and, with the
/// unsafe option, a name whose verdict is [`Unsafe`](NameVerdict::Unsafe)
/// made [`Junk`](NameVerdict::Junk) (with the rule that decided it) when
/// every unsafe rule that matches it is overridable, or else reported with
/// the rule that refuses it (see [`refusing_among`]). Of the options, only
/// the unsafe option changes a verdict; `recursive` means nothing to a name.
pub(crate) fn classify_bytes_with(name: &[u8], judge: Judge) -> NameVerdict {
    match classify_bytes(name, judge.host) {
        NameVerdict::Unsafe(rule) if judge.options.allows_unsafe() => {
            refusing_rule(name).map_or(NameVerdict::Junk(rule), NameVerdict::Unsafe)
        }
        verdict => verdict,
    }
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
/// neighbours are concerned, judged by its stored name and kind alone, as
/// `judge` judges: a regular file whose name is junk (an overridable one
/// with the unsafe option; a `.DS_Store` off macOS) or a describer, or a
/// directory whose name is a junk directory or a describer (folders are
/// never overridable). Used to settle companions and describers, which
/// depend on what lies beside them.
pub(crate) fn disposable_by_name(name: &[u8], kind: FileKind, judge: Judge) -> bool {
    match kind {
        FileKind::RegularFile => matches!(
            classify_bytes_with(name, judge),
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
/// `.DS_Store` and a `._NAME` are plain junk (see the platform rule in the
/// documentation of this module, and [`Rule::protected_on`]).
///
/// ```
/// use jetsam::{classify_name, NameVerdict};
///
/// assert!(classify_name("report.TEMP").is_junk());
/// assert!(matches!(classify_name("Cargo.lock"), NameVerdict::Unsafe(_)));
/// assert_eq!(classify_name("main.rs"), NameVerdict::Unlisted);
/// // Protected on macOS alone, where only the Finder reads them.
/// let on_macos = cfg!(target_os = "macos");
/// assert_eq!(matches!(classify_name("._photo.jpg"), NameVerdict::Companion(_)), on_macos);
/// assert_eq!(matches!(classify_name(".DS_Store"), NameVerdict::Describer(_)), on_macos);
/// assert_eq!(classify_name(".DS_Store").is_junk(), !on_macos);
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
/// else that must stay, is removed whole by
/// [`remove_empty_dir`](crate::remove_empty_dir); an unsafe one stops it.
/// Safe rules match their exact name alone; only ASCII letters fold, so a
/// look-alike outside ASCII is unlisted.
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

/// The entries of the folder `dir` with their kinds, read without following
/// symbolic links, as stored names (encoded bytes). `None` if the folder,
/// or any entry still in it, cannot be read: callers then keep whatever
/// they were settling, which is the safe outcome.
fn listing(dir: &Path) -> Option<Vec<(Vec<u8>, FileKind)>> {
    // DirEntry::metadata never follows a symbolic link.
    let entries = fs::read_dir(dir)
        .ok()?
        .map(|entry| entry.map(|entry| (entry.file_name(), entry.metadata())));
    collect_listing(entries)
}

/// Gathers the stored names and kinds of the entries of a listing, each
/// given as its name and the result of reading its metadata: `None` if the
/// listing, or the metadata of an entry still there, cannot be read; an
/// entry gone since the folder was read no longer counts.
fn collect_listing(
    entries: impl Iterator<Item = io::Result<(OsString, io::Result<fs::Metadata>)>>,
) -> Option<Vec<(Vec<u8>, FileKind)>> {
    let mut listed = Vec::new();
    for entry in entries {
        let (name, metadata) = entry.ok()?;
        let kind = match metadata {
            Ok(metadata) => FileKind::of(&metadata),
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        listed.push((name.as_encoded_bytes().to_vec(), kind));
    }
    Some(listed)
}

/// Whether the folder `dir` stores an entry named exactly `name`.
///
/// A case-insensitive volume finds `photo.JPG` when asked for `photo.jpg`;
/// the rules compare names exactly, so a verdict must rest on the name the
/// volume stores, never on the spelling that found it.
fn stored_exactly(dir: &Path, name: &[u8]) -> bool {
    listing(dir).is_some_and(|entries| entries.iter().any(|(stored, _)| stored == name))
}

/// Resolves a companion verdict for the file at `path` by looking beside
/// it, under `options`: the companion is junk if the file it accompanies is
/// gone, or is a junk regular file, a junk directory, or a describer.
/// Anything else that is there keeps the companion, which would otherwise
/// lose that thing's metadata.
fn resolve_companion(path: &Path, rule: &'static Rule, judge: Judge) -> NameVerdict {
    resolve_companion_with(path, rule, judge, |own| fs::symlink_metadata(own))
}

/// [`resolve_companion`], reading the status of the accompanied file with
/// `lstat` (the tests pass a failing one: a file that is there but cannot
/// be examined is impossible to stage on a real file system while its
/// companion, in the same folder, can be).
fn resolve_companion_with(
    path: &Path,
    rule: &'static Rule,
    judge: Judge,
    lstat: impl Fn(&Path) -> io::Result<fs::Metadata>,
) -> NameVerdict {
    let kept = NameVerdict::Companion(rule);
    // classify_bytes only returns Companion for a name with a valid target,
    // which accompanied_name finds the same way, so the target is always
    // found; the defaults are never used, but would name nothing found, and
    // keep the outcome safe if they ever were.
    let name = path.file_name().unwrap_or_default();
    let own_name = accompanied_name(rule, name).unwrap_or_default();
    let target = own_name.as_encoded_bytes();
    let own = path.with_file_name(&own_name);
    let disposable = match lstat(&own) {
        // Gone: the companion describes nothing any more.
        Err(cause)
            if matches!(
                cause.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return NameVerdict::Junk(rule);
        }
        // Present but unreadable: the companion is kept, as nothing can be
        // known about the file it describes.
        Err(_) => return kept,
        Ok(metadata) => accompanied_disposable(&own, target, FileKind::of(&metadata), judge),
    };
    // The file found must be stored under exactly the name the companion
    // implies: on a case-insensitive volume "._desktop.ini" finds
    // "Desktop.ini", which the rules do not call junk.
    if disposable && stored_exactly(folder_of(path), target) {
        NameVerdict::Junk(rule)
    } else {
        kept
    }
}

/// Whether the file that a companion accompanies, found at `own` under the
/// name `target` and of kind `kind`, lets the companion go, under
/// `options`: a regular file only if it is junk itself (its own companion
/// or describer settled in turn), a folder only if it is a junk or a
/// describer folder, whose metadata is no more worth keeping than the
/// folder; anything else (a link, a reparse point, a special file) never.
fn accompanied_disposable(own: &Path, target: &[u8], kind: FileKind, judge: Judge) -> bool {
    match kind {
        FileKind::RegularFile => classify_with(own, judge).is_ok_and(NameVerdict::is_junk),
        FileKind::Directory => disposable_by_name(target, FileKind::Directory, judge),
        _ => false,
    }
}

/// Resolves a describer verdict for the file at `path` by listing its
/// folder, under `options`: the describer is junk if every other entry is
/// another describer, a junk regular file, a junk directory, or a
/// companion that accompanies nothing that must stay. Anything else keeps
/// the describer, whose metadata (Finder comments, resource forks,
/// extended attributes) may exist nowhere else.
fn resolve_describer(path: &Path, rule: &'static Rule, judge: Judge) -> NameVerdict {
    resolve_describer_with(path, rule, judge, listing)
}

/// [`resolve_describer`], listing the folder with `list` (the tests pass a
/// failing one: a folder that cannot be listed while a file in it can be
/// examined is staged only with POSIX permissions).
fn resolve_describer_with(
    path: &Path,
    rule: &'static Rule,
    judge: Judge,
    list: impl Fn(&Path) -> Option<Vec<(Vec<u8>, FileKind)>>,
) -> NameVerdict {
    let kept = NameVerdict::Describer(rule);
    let Some(entries) = list(folder_of(path)) else {
        return kept;
    };
    let own = path.file_name().unwrap_or_default().as_encoded_bytes();
    let kinds: HashMap<&[u8], FileKind> = entries
        .iter()
        .map(|(name, kind)| (name.as_slice(), *kind))
        .collect();
    let all_disposable = entries.iter().all(|(name, kind)| {
        if name.as_slice() == own {
            return true;
        }
        match (*kind, classify_bytes(name, judge.host)) {
            // A companion counts if what it accompanies is this describer,
            // is gone, or is itself disposable.
            (FileKind::RegularFile, NameVerdict::Companion(companion)) => {
                companion_target(companion, name).is_some_and(|target| {
                    target == own
                        || kinds
                            .get(target)
                            .is_none_or(|&kind| disposable_by_name(target, kind, judge))
                })
            }
            _ => disposable_by_name(name, *kind, judge),
        }
    });
    if all_disposable {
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
    classify_with(path.as_ref(), Judge::here(Options::new()))
}

/// Classifies the file at `path` as [`classify`] does, as `judge` judges: a
/// name that the unsafe option makes junk is junk (see
/// [`classify_bytes_with`]), a `.DS_Store` or a `._NAME` off macOS is junk,
/// and companions and describers are settled by the same judge, so that an
/// overridable file beside a describer counts as junk there too. What
/// [`is_junk_file`] answers, and what `is-junk-file --unsafe` explains.
///
/// # Errors
///
/// As [`classify`].
pub(crate) fn classify_with(path: &Path, judge: Judge) -> Result<NameVerdict> {
    // symlink_metadata is lstat: the link itself, never its target.
    let metadata = fs::symlink_metadata(path).map_err(|cause| lstat_error(path, cause))?;
    match FileKind::of(&metadata) {
        FileKind::RegularFile => {
            // On Windows the stored name may be unknowable (see
            // judged_name). Elsewhere a regular file always has a last
            // component, and it is the name stored.
            #[cfg(windows)]
            let name = judged_name(path);
            #[cfg(not(windows))]
            let name = Some(path.file_name().unwrap_or_default().to_owned());
            Ok(classify_stored(path, name.as_deref(), judge))
        }
        kind => Err(JetsamError::NotAFile {
            path: path.to_path_buf(),
            kind,
        }),
    }
}

/// Classifies the regular file at `path` by `name`, the name the file
/// system stores for it, under `options`, settling a companion or a
/// describer by looking beside it under that name. `None`, a stored name
/// that cannot be known, keeps the file (the safe outcome).
fn classify_stored(path: &Path, name: Option<&OsStr>, judge: Judge) -> NameVerdict {
    let Some(name) = name else {
        return NameVerdict::Unlisted;
    };
    // Settling looks beside the file under the name it is judged by.
    let path = path.with_file_name(name);
    match classify_bytes_with(name.as_encoded_bytes(), judge) {
        NameVerdict::Companion(rule) => resolve_companion(&path, rule, judge),
        NameVerdict::Describer(rule) => resolve_describer(&path, rule, judge),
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
/// With [`Options::allow_unsafe`], a file whose name only overridable
/// unsafe rules match is junk too (see [`is_junk_name`]), and counts as
/// junk beside a companion or a describer. The option `recursive` means
/// nothing to a file and is ignored.
///
/// The name is judged as given; on a case-insensitive volume, give it as
/// the volume stores it (from a directory listing, for example).
///
/// ```
/// # fn main() -> std::io::Result<()> {
/// use jetsam::{is_junk_file, Options};
///
/// let folder = tempfile::tempdir()?;
/// let backup = folder.path().join("report.bak");
/// std::fs::write(&backup, b"")?;
/// assert!(!is_junk_file(&backup, &Options::new()));
/// assert!(is_junk_file(&backup, &Options::new().allow_unsafe(true)));
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn is_junk_file(path: impl AsRef<Path>, options: &Options) -> bool {
    classify_with(path.as_ref(), Judge::here(*options)).is_ok_and(NameVerdict::is_junk)
}

#[cfg(test)]
mod tests {
    //! Unit tests of companions, describers and the order in which rules
    //! decide; extension extraction and pattern matching are tested in
    //! `crate::matching`.

    use super::*;

    /// The judgement on macOS, where `.DS_Store` and `._NAME` are
    /// protected, with `options`.
    const fn mac(options: Options) -> Judge {
        Judge {
            options,
            host: Some(Platform::MacOs),
        }
    }

    /// The judgement on every other platform, where they are plain junk,
    /// with `options`.
    const fn elsewhere(options: Options) -> Judge {
        Judge {
            options,
            host: None,
        }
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
            let file = |name: &[u8]| disposable_by_name(name, FileKind::RegularFile, judge);
            let folder = |name: &[u8]| disposable_by_name(name, FileKind::Directory, judge);
            assert!(file(b"a.temp") && file(b".DS_Store"));
            assert!(folder(b"@eaDir") && folder(b".AppleDouble"));
            assert!(!folder(b"a.temp") && !folder(b".Trashes"));
            assert!(!file(b"main.rs") && !file(b"a.tmp"));
            assert!(!disposable_by_name(b"a.temp", FileKind::Symlink, judge));
            assert!(!folder(b"a.bak"));
        }
        // A companion counts by its name only off macOS, where it is junk.
        assert!(!disposable_by_name(
            b"._x",
            FileKind::RegularFile,
            mac(plain)
        ));
        assert!(disposable_by_name(
            b"._x",
            FileKind::RegularFile,
            elsewhere(plain)
        ));
        // An overridable file counts with the unsafe option alone.
        for judge in [mac(plain), elsewhere(plain)] {
            assert!(!disposable_by_name(b"a.bak", FileKind::RegularFile, judge));
        }
        for judge in [mac(allowing), elsewhere(allowing)] {
            assert!(disposable_by_name(b"a.bak", FileKind::RegularFile, judge));
        }
    }

    /// The platform rule: `.DS_Store` and `._NAME` keep their protection on
    /// macOS alone and are plain junk elsewhere, by the rule that names the
    /// platform; the folder describers are protected everywhere; nothing
    /// unsafe changes; the public classification is that of the platform it
    /// runs on.
    #[test]
    fn the_macos_metadata_is_protected_on_macos_alone() {
        for name in [".DS_Store", "._photo.jpg"] {
            let protected = classify_bytes(name.as_bytes(), Some(Platform::MacOs));
            assert!(
                matches!(
                    protected,
                    NameVerdict::Describer(_) | NameVerdict::Companion(_)
                ),
                "{protected:?}"
            );
            let elsewhere = classify_bytes(name.as_bytes(), None);
            assert!(
                matches!(elsewhere, NameVerdict::Junk(rule) if rule.protected_on == Some(Platform::MacOs)),
                "{elsewhere:?}"
            );
            #[cfg(target_os = "macos")]
            assert_eq!(classify_name(name), protected);
            #[cfg(not(target_os = "macos"))]
            assert_eq!(classify_name(name), elsewhere);
        }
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
            (".swp", ".swp"),
            ("._x.swn", "swn"),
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
                            host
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

    /// Of the rules that match a name, the first unsafe one that is not
    /// overridable refuses it, the patterns before the extension; an exact
    /// name decides alone, refusing only when it is unsafe and not
    /// overridable; nothing refuses where every unsafe rule is overridable.
    #[test]
    fn refusing_rules_are_found_among_the_matches() {
        let rule = |key: &'static str, safe: bool, overridable: bool| Rule {
            kind: data::RuleKind::Pattern,
            key,
            category: data::Category::Backup,
            safe,
            companion: false,
            describer: false,
            overridable,
            protected_on: None,
            note: None,
        };
        let open = rule("open", false, true);
        let shut = rule("shut", false, false);
        let later = rule("later", false, false);
        let safe = rule("safe", true, false);
        assert_eq!(refusing_among(None, [&open, &safe], Some(&open)), None);
        assert_eq!(
            refusing_among(None, [&open, &shut, &later], Some(&open)),
            Some(&shut)
        );
        assert_eq!(refusing_among(None, [&open], Some(&shut)), Some(&shut));
        assert_eq!(refusing_among(None, [], None), None);
        // The exact name alone: overridable, it lets the name go whatever
        // else would match; not overridable, it refuses; safe, it refuses
        // nothing.
        assert_eq!(refusing_among(Some(&open), [&shut], Some(&shut)), None);
        assert_eq!(refusing_among(Some(&shut), [&open], None), Some(&shut));
        assert_eq!(refusing_among(Some(&safe), [&shut], Some(&shut)), None);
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
        let gone = (
            OsString::from("gone"),
            Err(io::Error::from(io::ErrorKind::NotFound)),
        );
        assert_eq!(collect_listing([Ok(gone)].into_iter()), Some(Vec::new()));
        let unreadable = (
            OsString::from("x"),
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        );
        assert_eq!(collect_listing([Ok(unreadable)].into_iter()), None);
        let failed: io::Result<(OsString, io::Result<fs::Metadata>)> =
            Err(io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(collect_listing([failed].into_iter()), None);
        let here = (OsString::from("here"), fs::symlink_metadata("."));
        assert_eq!(
            collect_listing([Ok(here)].into_iter()),
            Some(vec![(b"here".to_vec(), FileKind::Directory)])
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
            mac(plain)
        ));
        assert!(!accompanied_disposable(
            &kept,
            b"notes.txt",
            FileKind::RegularFile,
            mac(plain)
        ));
        // An overridable file lets its companion go with the option alone.
        assert!(!accompanied_disposable(
            &backup,
            b"notes.bak",
            FileKind::RegularFile,
            mac(plain)
        ));
        assert!(accompanied_disposable(
            &backup,
            b"notes.bak",
            FileKind::RegularFile,
            mac(plain.allow_unsafe(true))
        ));
        let folder = Path::new("d/__pycache__");
        assert!(accompanied_disposable(
            folder,
            b"__pycache__",
            FileKind::Directory,
            mac(plain)
        ));
        let photos = Path::new("d/Photos");
        assert!(!accompanied_disposable(
            photos,
            b"Photos",
            FileKind::Directory,
            mac(plain)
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
                !accompanied_disposable(&junk, b"a.temp", kind, mac(plain)),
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
        assert_eq!(
            classify_stored(path, None, mac(plain)),
            NameVerdict::Unlisted
        );
        assert!(classify_stored(path, Some(OsStr::new("a.temp")), mac(plain)).is_junk());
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
            mac(Options::new()),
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
}
