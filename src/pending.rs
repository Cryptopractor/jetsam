/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The list of the files that Windows renames or deletes at its next start
 * (PendingFileRenameOperations), on which no file is junk.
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
//! The list of operations that Windows makes at its next start, on which no
//! file is junk (the owner's decision 15 of 2nd December 2026).
//!
//! `MoveFileEx` with `MOVEFILE_DELAY_UNTIL_REBOOT` registers a file to be
//! renamed or deleted when Windows next starts, in the registry values
//! `PendingFileRenameOperations` and `PendingFileRenameOperations2` of
//! `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`, which the
//! session manager reads in that order, as one list: multi-strings of
//! pairs, a source and a destination, the destination empty for a deletion.
//! The installer system NSIS stages an in-use library so, as a `.tmp` file
//! renamed into place at the restart, and Windows Update does the same: a
//! file named there, as source or destination, is kept whatever its age or
//! its name, and so is every file inside a folder named there.
//!
//! # How an entry is read
//!
//! An entry is an NT path, which may carry markers before it, and comes in
//! several forms (review findings R1 and R2 of 2nd December 2026):
//!
//! - **Markers.** The session manager skips a leading `@` on the source of
//!   a deletion and a leading `!` or `@` on a destination (`!`: the rename
//!   replaces an existing file; the session manager of `ReactOS`, `smss`,
//!   in `SmpProcessFileRenames`);
//!   Windows 10 22H2 and Windows 11 write `*1` or `*2` before sources
//!   themselves (Sysinternals' `pendmoves`, issues 882 and 956 of
//!   `MicrosoftDocs/sysinternals`). No public source gives an order between
//!   them, so every leading marker is removed, in any order and any number,
//!   from every source and destination: `*` followed by digits, `!` and `@`
//!   (see [`strip_markers`]). A real NT path begins with `\`, so nothing of
//!   a path is ever taken for a marker.
//! - **Forms.** `\??\X`, `\DosDevices\X` and `\GLOBAL??\X` name the same
//!   thing (`\??\UNC\server\share` a share); `\Device\Mup\server\share` a
//!   share; `\Device\NAME\…` a device, which is mapped to the drive or the
//!   volume that names it (`QueryDosDeviceW`: drives first, then volume
//!   names `Volume{…}`), asked for only where an entry needs it. A Win32
//!   path, which no program that asks the system to queue an operation
//!   writes, names its file all the same, and is recognised, so that the
//!   file it names is kept: `C:\…`, `\\?\…`, `\\.\…` and a share's
//!   `\\server\share\…`. Off Windows, where no system keeps the list and
//!   only the tests give one, an absolute path (`/…`) is taken as written.
//! - **Anything else cannot be resolved**, and makes the whole list
//!   unreadable for the call (it fails closed): a file it might name could
//!   not be recognised.
//!
//! # How a file is compared with the list
//!
//! Every judgement of a file on disk consults the list for every verdict
//! it gives, before the name is judged: `classify` answers
//! `NameVerdict::PendingReboot` for a listed file, a removal refuses it with
//! `NonJunkReason::PendingReboot`, and a cleaning keeps it, with its
//! companion and the describer of its folder. A file is listed when its
//! identity is that of a listed file, or its final path is a listed path,
//! or lies inside one (review finding F11: a folder that is renamed or
//! deleted at the restart takes its contents with it); paths are compared
//! as Windows compares them, by their UTF-16 units (a lone surrogate is
//! compared as it is, finding PY-F4), without regard to case. A file of
//! which neither the identity nor the final path can be had is taken to be
//! listed; and one whose final path cannot be had, where the list names a
//! folder, too ([`Pending::holds`]: it fails closed).
//!
//! # When the list cannot be read
//!
//! The list is read once on each public call (it changes over time), only
//! on Windows; elsewhere it is empty and nothing is read. A list that is
//! absent is empty. One that cannot be read (a failure of the registry, a
//! value too large, an entry that cannot be resolved) makes every
//! judgement of that call fail closed ([`AgeBy::Newest`]): every age is
//! reckoned from the newest of the file's modification, change and creation
//! times, which a staged library's fresh change and creation times keep
//! young, and the unsafe option's overridable rules are suspended, so that
//! only safe junk goes (the decisions on the review). The parsing of the
//! values and the comparison of paths are pure, here, and tested on every
//! platform.

use std::io;
use std::path::{Path, PathBuf};

use crate::is_junk::AgeBy;
use crate::is_junk::FileKind;
use crate::remove_empty::backend::{Backend, Identity};

/// An identity of which nothing is known: compared by its path alone.
pub(crate) const UNKNOWN: Identity = Identity {
    device: None,
    inode: None,
};

/// `\` as a UTF-16 unit.
const BACKSLASH: u16 = 0x5C;

/// The map of the devices of the system to the names by which Win32 opens
/// them: each device's path (`\Device\HarddiskVolume3`), as [`path_key`]
/// compares it, and its drive (`C:`) or volume name (`Volume{…}`), the
/// drives first (see `windows_info::device_map`).
pub(crate) type Devices = Vec<(Vec<u16>, Vec<u16>)>;

/// The files on the list of reboot operations, as a judgement compares a
/// file with them: the key of each path as listed, and of its final path
/// where it can be resolved (see [`path_key`]), the identity of each that
/// could be examined (both catch 8.3 short names, links and other spellings
/// of the same file), and whether any of them is a folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Pending {
    /// The keys of the paths listed.
    keys: Vec<Vec<u16>>,
    /// The identities of the files listed that could be examined.
    identities: Vec<Identity>,
    /// Whether a path listed was examined as a folder, which holds every
    /// file inside it.
    folders: bool,
}

impl Pending {
    /// No file listed: the list of a platform other than Windows, or one
    /// absent.
    pub(crate) const fn none() -> Self {
        Self {
            keys: Vec::new(),
            identities: Vec::new(),
            folders: false,
        }
    }

    /// The list of the paths `paths`, each examined through `identity`
    /// (`None` if it cannot be), and none resolved: the tests' way of naming
    /// files by their identity or their path alone.
    #[cfg(test)]
    pub(crate) fn of(paths: &[Vec<u16>], identity: impl FnMut(&Path) -> Option<Identity>) -> Self {
        Self::resolved(paths, identity, |_| None)
    }

    /// The list of the paths `paths`, each examined through `identity`
    /// (`None` if it cannot be) and resolved through `canonical` (see
    /// [`Self::examined`]); none taken for a folder: the tests' way of
    /// naming files.
    #[cfg(test)]
    pub(crate) fn resolved(
        paths: &[Vec<u16>],
        mut identity: impl FnMut(&Path) -> Option<Identity>,
        canonical: impl FnMut(&Path) -> Option<PathBuf>,
    ) -> Self {
        Self::examined(
            paths,
            |path| identity(path).map(|found| (found, false)),
            canonical,
        )
    }

    /// The list of the paths `paths` (Win32 paths, or NT paths in the form
    /// `\??\…`), each examined through `examine` (its identity, and whether
    /// it is a folder; `None` if it cannot be examined) and resolved through
    /// `canonical` to its final path (`None` if it cannot be), whose key is
    /// kept beside the key of the path as listed: a list that names a file
    /// by an 8.3 short name, or through a link, then names its final path
    /// too, which a backend that knows no identities (the path-based backend
    /// on Windows) compares a file's final path with.
    pub(crate) fn examined(
        paths: &[Vec<u16>],
        mut examine: impl FnMut(&Path) -> Option<(Identity, bool)>,
        mut canonical: impl FnMut(&Path) -> Option<PathBuf>,
    ) -> Self {
        let mut pending = Self::none();
        for path in paths {
            let openable = openable(path);
            if let Some((found, folder)) = examine(&openable) {
                pending.identities.push(found);
                pending.folders |= folder;
            }
            if let Some(resolved) = canonical(&openable) {
                pending.keys.push(path_key(&units_of(&resolved)));
            }
            pending.keys.push(path_key(path));
        }
        pending
    }

    /// Whether no file is listed.
    pub(crate) fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Whether the file of the identity `identity`, whose final path
    /// `final_path` gives (asked only where an identity alone cannot tell),
    /// is listed: by its identity, where both its parts are known, or by its
    /// final path, compared as Windows compares paths, which is listed or
    /// lies inside a listed folder. Where the final path cannot be had, it
    /// cannot be told whether the file is listed, and it is taken to be
    /// (kept: it fails closed), unless its identity is wholly known and the
    /// list names no folder, when only its own identity could list it.
    pub(crate) fn holds(
        &self,
        identity: Identity,
        final_path: impl FnOnce() -> Option<PathBuf>,
    ) -> bool {
        if self.is_empty() {
            return false;
        }
        let known = identity.device.is_some() && identity.inode.is_some();
        let same =
            |found: &Identity| found.device == identity.device && found.inode == identity.inode;
        if known && self.identities.iter().any(same) {
            return true;
        }
        match final_path() {
            Some(path) => {
                let key = path_key(&units_of(&path));
                self.keys.iter().any(|listed| within(&key, listed))
            }
            None => !known || self.folders,
        }
    }
}

/// Whether the key `key` is the key `listed`, or lies inside it (`listed`
/// and a separator begin it).
fn within(key: &[u16], listed: &[u16]) -> bool {
    key == listed
        || (key.len() > listed.len() && key.starts_with(listed) && key[listed.len()] == BACKSLASH)
}

/// The UTF-16 units of `text`.
fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// The UTF-16 units of the path `path`: on Windows as the system stores
/// them, a lone surrogate included; elsewhere (where no system has the list,
/// and the tests stage one) its text.
fn units_of(path: &Path) -> Vec<u16> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;
        path.as_os_str().encode_wide().collect()
    }
    #[cfg(not(windows))]
    {
        path.to_string_lossy().encode_utf16().collect()
    }
}

/// The path of the UTF-16 units `units`: on Windows as they are, a lone
/// surrogate included; elsewhere their text.
fn path_of(units: &[u16]) -> PathBuf {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt as _;
        PathBuf::from(std::ffi::OsString::from_wide(units))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(String::from_utf16_lossy(units))
    }
}

/// `text` without the ASCII prefix `prefix`, compared without regard to
/// ASCII case, or `None` where it does not begin so.
fn strip_ascii_prefix<'a>(text: &'a [u16], prefix: &str) -> Option<&'a [u16]> {
    let head = text.get(..prefix.len())?;
    let matches = head
        .iter()
        .zip(prefix.bytes())
        .all(|(&unit, byte)| u8::try_from(unit).is_ok_and(|unit| unit.eq_ignore_ascii_case(&byte)));
    matches.then(|| &text[prefix.len()..])
}

/// An entry of the list without its leading markers: `*` followed by one or
/// more ASCII digits, `!` and `@`, in any order and any number (see the
/// module docs). A `*` that no digit follows is not a marker, and stays.
pub(crate) fn strip_markers(mut entry: &[u16]) -> &[u16] {
    loop {
        match entry {
            [first, rest @ ..] if *first == u16::from(b'!') || *first == u16::from(b'@') => {
                entry = rest;
            }
            [first, rest @ ..] if *first == u16::from(b'*') => {
                let digits = rest
                    .iter()
                    .take_while(|&&unit| (u16::from(b'0')..=u16::from(b'9')).contains(&unit))
                    .count();
                if digits == 0 {
                    return entry;
                }
                entry = &rest[digits..];
            }
            _ => return entry,
        }
    }
}

/// The entries of the multi-string `multi` (its UTF-16 units), the values
/// of the list read one after the other: every string that is not empty
/// (the empty destinations of deletions, and the terminators, are not
/// paths), its markers removed (see [`strip_markers`]); a string of markers
/// alone names nothing, and is left out too.
pub(crate) fn entries(multi: &[u16]) -> Vec<Vec<u16>> {
    multi
        .split(|&unit| unit == 0)
        .map(strip_markers)
        .filter(|entry| !entry.is_empty())
        .map(<[u16]>::to_vec)
        .collect()
}

/// The error of an entry that cannot be resolved to a path that Win32
/// opens, which makes the list unreadable (see the module docs).
fn unresolvable(entry: &[u16]) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "an entry of the list of reboot operations names no path that can be resolved: {}",
            String::from_utf16_lossy(entry)
        ),
    )
}

/// Whether the entry `entry` (its markers removed) names a device that only
/// the map of devices can resolve: `\Device\…`, but for `\Device\Mup\…`.
fn names_a_device(entry: &[u16]) -> bool {
    strip_ascii_prefix(entry, r"\Device\").is_some()
        && strip_ascii_prefix(entry, r"\Device\Mup\").is_none()
}

/// The Win32 path, in its verbatim form (`\\?\…`), of the entry `entry`
/// (its markers removed), with the map of devices `devices` (empty where no
/// entry needed it; see the module docs); an entry of no form that can be
/// resolved is an error.
fn win32_path(entry: &[u16], devices: &Devices) -> io::Result<Vec<u16>> {
    if let Some(path) = written_path(entry) {
        return Ok(path);
    }
    let verbatim = |rest: &[u16]| verbatim_of(rest).ok_or_else(|| unresolvable(entry));
    for namespace in [r"\??\", r"\DosDevices\", r"\GLOBAL??\"] {
        if let Some(rest) = strip_ascii_prefix(entry, namespace) {
            return verbatim(rest);
        }
    }
    if let Some(share) = strip_ascii_prefix(entry, r"\Device\Mup\") {
        return verbatim(&[units(r"UNC\").as_slice(), share].concat());
    }
    if let Some(rest) = strip_ascii_prefix(entry, r"\Device\") {
        let end = rest
            .iter()
            .position(|&unit| unit == BACKSLASH)
            .unwrap_or(rest.len());
        let device = path_key(&entry[..r"\Device\".len() + end]);
        let tail = &rest[end..];
        if end > 0
            && let Some((_, name)) = devices.iter().find(|(key, _)| *key == device)
        {
            let tail = if tail.is_empty() {
                &[BACKSLASH][..]
            } else {
                tail
            };
            return Ok([units(r"\\?\").as_slice(), name, tail].concat());
        }
    }
    Err(unresolvable(entry))
}

/// The verbatim Win32 path (`\\?\…`) of what follows a namespace's prefix
/// (`rest`): a share where `UNC\` begins it, anything else as it is; `None`
/// where nothing follows, which names nothing.
fn verbatim_of(rest: &[u16]) -> Option<Vec<u16>> {
    match strip_ascii_prefix(rest, r"UNC\") {
        Some(share) if !share.is_empty() => Some([units(r"\\?\UNC\").as_slice(), share].concat()),
        None if !rest.is_empty() => Some([units(r"\\?\").as_slice(), rest].concat()),
        _ => None,
    }
}

/// The verbatim Win32 path of an entry that is already a path of Win32,
/// absolute (see the module docs): `X:\…` (a drive, its letter ASCII),
/// `\\?\…` and `\\.\…` (a verbatim or a device path), `\\server\share\…`
/// (a share, its server and share named); off Windows, an absolute path
/// (`/…`) as written. `None` for anything else.
fn written_path(entry: &[u16]) -> Option<Vec<u16>> {
    let letter = |unit: &u16| u8::try_from(*unit).is_ok_and(|byte| byte.is_ascii_alphabetic());
    if let [drive, colon, separator, ..] = entry
        && letter(drive)
        && *colon == u16::from(b':')
        && *separator == BACKSLASH
    {
        return Some([units(r"\\?\").as_slice(), entry].concat());
    }
    for prefix in [r"\\?\", r"\\.\"] {
        if let Some(rest) = strip_ascii_prefix(entry, prefix) {
            return verbatim_of(rest);
        }
    }
    if let Some(share) = strip_ascii_prefix(entry, r"\\") {
        let mut parts = share.split(|&unit| unit == BACKSLASH);
        let named = parts.next().is_some_and(|server| !server.is_empty())
            && parts.next().is_some_and(|name| !name.is_empty());
        return named.then(|| [units(r"\\?\UNC\").as_slice(), share].concat());
    }
    (!cfg!(windows) && entry.first() == Some(&u16::from(b'/'))).then(|| entry.to_vec())
}

/// The Win32 paths of the entries of the multi-string `multi` (see
/// [`entries`] and the module docs), the map of devices asked of `devices`
/// once, where an entry first names a device; an error, which makes the
/// list unreadable, if any entry cannot be resolved, or the map is needed
/// and cannot be had.
pub(crate) fn win32_paths(
    multi: &[u16],
    devices: impl FnOnce() -> io::Result<Devices>,
) -> io::Result<Vec<Vec<u16>>> {
    let mut source = Some(devices);
    let mut map = Devices::new();
    let mut paths = Vec::new();
    for entry in entries(multi) {
        if names_a_device(&entry)
            && let Some(ask) = source.take()
        {
            map = ask()?;
        }
        paths.push(win32_path(&entry, &map)?);
    }
    Ok(paths)
}

/// The key that a path is compared by, as Windows compares paths: its
/// separators made `\`, the prefix of the NT namespace (`\??\`) or the
/// verbatim one (`\\?\`) removed, `UNC\` after it made the `\\` of a share,
/// trailing `\` removed, and each character in upper case where its upper
/// case is one character (paths are compared without regard to case, by a
/// table of one unit for one, so `ß` stays `ß`); a lone surrogate is kept
/// as it is (finding PY-F4: the two languages key it alike). The key is the
/// UTF-16 units, compared unit for unit.
pub(crate) fn path_key(path: &[u16]) -> Vec<u16> {
    let text: Vec<u16> = path
        .iter()
        .map(|&unit| {
            if unit == u16::from(b'/') {
                BACKSLASH
            } else {
                unit
            }
        })
        .collect();
    let rest = strip_ascii_prefix(&text, r"\??\").or_else(|| strip_ascii_prefix(&text, r"\\?\"));
    let plain = match rest {
        Some(rest) => match strip_ascii_prefix(rest, r"UNC\") {
            Some(share) => [units(r"\\").as_slice(), share].concat(),
            None => rest.to_vec(),
        },
        None => text,
    };
    let end = plain
        .iter()
        .rposition(|&unit| unit != BACKSLASH)
        .map_or(0, |last| last + 1);
    let mut key = Vec::with_capacity(end);
    for item in char::decode_utf16(plain[..end].iter().copied()) {
        match item {
            Ok(character) => {
                let mut upper = character.to_uppercase();
                let single = match (upper.next(), upper.next()) {
                    (Some(one), None) => one,
                    _ => character,
                };
                let mut buffer = [0; 2];
                key.extend_from_slice(single.encode_utf16(&mut buffer));
            }
            Err(lone) => key.push(lone.unpaired_surrogate()),
        }
    }
    key
}

/// The path to examine a listed file by: as written, but for the prefix of
/// the NT namespace (`\??\`), which only the native calls read, and which
/// becomes the verbatim prefix of Win32 (`\\?\`), for a share
/// `\\?\UNC\`, so that the path is still taken name for name.
fn openable(path: &[u16]) -> PathBuf {
    match strip_ascii_prefix(path, r"\??\") {
        Some(rest) => path_of(&[units(r"\\?\").as_slice(), rest].concat()),
        None => path_of(path),
    }
}

/// The list of reboot operations of this system, read through `read` (the
/// registry's values, merged: `Ok(None)` if both are absent; see
/// `remove_empty::windows::pending_value`), each file examined through
/// `backend`, and how ages are reckoned for the call: by the modification
/// time, or, where the list cannot be read, by the newest of the file's
/// times, the unsafe option suspended ([`AgeBy::Newest`]; see the module
/// docs). The map of devices is this system's.
pub(crate) fn prepare<B: Backend>(
    backend: &B,
    read: impl FnOnce() -> io::Result<Option<Vec<u16>>>,
) -> (Pending, AgeBy) {
    prepare_with(backend, read, devices_here)
}

/// [`prepare`], with the map of devices asked of `devices` (the tests give
/// their own).
pub(crate) fn prepare_with<B: Backend>(
    backend: &B,
    read: impl FnOnce() -> io::Result<Option<Vec<u16>>>,
    devices: impl FnOnce() -> io::Result<Devices>,
) -> (Pending, AgeBy) {
    let paths = match read()
        .and_then(|value| value.map(|multi| win32_paths(&multi, devices)).transpose())
    {
        Ok(None) => return (Pending::none(), AgeBy::Modified),
        Ok(Some(paths)) => paths,
        Err(_) => return (Pending::none(), AgeBy::Newest),
    };
    let pending = Pending::examined(
        &paths,
        |path| examination(backend, path),
        |path| std::fs::canonicalize(path).ok(),
    );
    (pending, AgeBy::Modified)
}

/// What `backend` says of the listed path `path`: its identity, and whether
/// it is a folder; `None` if it cannot be examined.
fn examination<B: Backend>(backend: &B, path: &Path) -> Option<(Identity, bool)> {
    backend
        .stat_path(path)
        .ok()
        .map(|meta| (meta.identity(), meta.kind == FileKind::Directory))
}

/// The value as this platform reads it: on Windows, the registry's two
/// values, merged (see `remove_empty::windows::pending_value`).
#[cfg(windows)]
pub(crate) fn read_here() -> io::Result<Option<Vec<u16>>> {
    crate::remove_empty::pending_value()
}

/// The value as this platform reads it: no other platform has the list, so
/// none, and nothing is read.
#[cfg(not(windows))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is that of the Windows function, which can fail"
)]
pub(crate) const fn read_here() -> io::Result<Option<Vec<u16>>> {
    Ok(None)
}

/// The map of the devices of this system: on Windows, from
/// `QueryDosDeviceW` (see `remove_empty::windows::dos_devices`).
#[cfg(windows)]
fn devices_here() -> io::Result<Devices> {
    crate::remove_empty::dos_devices()
}

/// The map of the devices of this system: no other platform names devices
/// so, and no entry is ever read there.
#[cfg(not(windows))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is that of the Windows function, which can fail"
)]
fn devices_here() -> io::Result<Devices> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    //! Tests of the list of reboot operations, on every platform.

    use std::cell::Cell;

    use super::*;

    /// The multi-string of `text`, with `\0` standing for a NUL.
    fn multi(text: &str) -> Vec<u16> {
        units(text)
    }

    /// The device map of a system with the volume of `C:` and one volume
    /// mounted on no drive.
    #[allow(
        clippy::unnecessary_wraps,
        reason = "it stands for the system's map, which can fail"
    )]
    fn devices() -> io::Result<Devices> {
        Ok(vec![
            (path_key(&units(r"\Device\HarddiskVolume3")), units("C:")),
            (
                path_key(&units(r"\Device\HarddiskVolume7")),
                units("Volume{01234567-89ab-cdef-0123-456789abcdef}"),
            ),
        ])
    }

    /// No device map: it must not be asked for.
    fn unasked() -> io::Result<Devices> {
        Err(io::Error::other("the map of devices was asked for"))
    }

    /// Markers are removed in any order and any number: `*` and its digits,
    /// `!` and `@`; a `*` without a digit is no marker, and nothing of a
    /// path that begins with `\` is ever taken for one.
    #[test]
    fn markers_are_removed_in_any_order() {
        let stripped = |text: &str| String::from_utf16_lossy(strip_markers(&units(text)));
        assert_eq!(stripped(r"*1\??\C:\a.tmp"), r"\??\C:\a.tmp");
        assert_eq!(stripped(r"*2\??\C:\a.tmp"), r"\??\C:\a.tmp");
        assert_eq!(stripped(r"*12!\??\C:\a.tmp"), r"\??\C:\a.tmp");
        assert_eq!(stripped(r"!*1\??\C:\a.tmp"), r"\??\C:\a.tmp");
        assert_eq!(stripped(r"@!@*3*4\??\C:\a.tmp"), r"\??\C:\a.tmp");
        assert_eq!(stripped(r"@\??\C:\a.tmp"), r"\??\C:\a.tmp");
        assert_eq!(stripped(r"*\??\C:\a.tmp"), r"*\??\C:\a.tmp");
        assert_eq!(stripped(r"\??\C:\!a.tmp"), r"\??\C:\!a.tmp");
        assert_eq!(stripped("*1"), "");
        assert_eq!(stripped(""), "");
    }

    /// The multi-string is read as Windows writes it: pairs of source and
    /// destination, an empty destination for a deletion, markers before
    /// either, two NULs at its end; every path that is not empty is kept,
    /// without its markers, and a string of markers alone is no path.
    #[test]
    fn the_multi_string_is_parsed() {
        let value = multi(
            "*1\\??\\C:\\Temp\\nsa1.tmp\0!\\??\\C:\\Program Files\\App\\lib.dll\0\\??\\C:\\old.txt\0\0!\0\0\0",
        );
        assert_eq!(
            entries(&value),
            [
                units(r"\??\C:\Temp\nsa1.tmp"),
                units(r"\??\C:\Program Files\App\lib.dll"),
                units(r"\??\C:\old.txt"),
            ]
        );
        assert_eq!(entries(&[]), Vec::<Vec<u16>>::new());
        assert_eq!(entries(&multi("\0\0")), Vec::<Vec<u16>>::new());
    }

    /// Every form of an NT path is resolved to the Win32 path that opens it:
    /// the namespaces `\??\`, `\DosDevices\` and `\GLOBAL??\` in any case,
    /// shares by `UNC\` and `\Device\Mup\`, and devices by the map of
    /// devices, a drive or a volume name; anything else cannot be resolved,
    /// and makes the whole list unreadable.
    #[test]
    fn every_form_of_an_entry_is_resolved_or_refused() {
        let resolved = |text: &str| {
            win32_paths(&multi(text), devices).map(|paths| {
                paths
                    .iter()
                    .map(|path| String::from_utf16_lossy(path))
                    .collect::<Vec<_>>()
            })
        };
        let one = |text: &str| resolved(text).expect("resolved").remove(0);
        assert_eq!(one(r"*1\??\C:\Temp\a.tmp"), r"\\?\C:\Temp\a.tmp");
        assert_eq!(one(r"\DosDevices\C:\Temp\a.tmp"), r"\\?\C:\Temp\a.tmp");
        assert_eq!(one(r"\dosdevices\C:\Temp\a.tmp"), r"\\?\C:\Temp\a.tmp");
        assert_eq!(one(r"\GLOBAL??\C:\Temp\a.tmp"), r"\\?\C:\Temp\a.tmp");
        assert_eq!(
            one(r"\??\UNC\server\share\a.tmp"),
            r"\\?\UNC\server\share\a.tmp"
        );
        assert_eq!(
            one(r"\Device\Mup\server\share\a.tmp"),
            r"\\?\UNC\server\share\a.tmp"
        );
        assert_eq!(
            one(r"\Device\HarddiskVolume3\Temp\a.tmp"),
            r"\\?\C:\Temp\a.tmp"
        );
        assert_eq!(
            one(r"\DEVICE\harddiskvolume3\Temp\a.tmp"),
            r"\\?\C:\Temp\a.tmp"
        );
        assert_eq!(one(r"\Device\HarddiskVolume3"), r"\\?\C:\");
        assert_eq!(
            one(r"@\Device\HarddiskVolume7\a.tmp"),
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\a.tmp"
        );
        // Win32 paths name their files too.
        assert_eq!(one(r"C:\Temp\a.tmp"), r"\\?\C:\Temp\a.tmp");
        assert_eq!(one(r"*1z:\a.tmp"), r"\\?\z:\a.tmp");
        assert_eq!(one(r"\\?\C:\Temp\a.tmp"), r"\\?\C:\Temp\a.tmp");
        assert_eq!(one(r"\\.\C:\Temp\a.tmp"), r"\\?\C:\Temp\a.tmp");
        assert_eq!(one(r"\\server\share\a.tmp"), r"\\?\UNC\server\share\a.tmp");
        assert_eq!(one(r"\\server\share"), r"\\?\UNC\server\share");
        #[cfg(not(windows))]
        assert_eq!(one("/tmp/a.tmp"), "/tmp/a.tmp");
        #[cfg(windows)]
        assert!(resolved("/tmp/a.tmp").is_err());
        for unresolvable in [
            r"\Device\HarddiskVolume9\a.tmp",
            r"\Device\",
            r"\Device\\a.tmp",
            r"\??\",
            r"\Device\Mup\",
            r"\??\UNC\",
            r"C:Temp\a.tmp",
            r"1:\Temp\a.tmp",
            r"é:\Temp\a.tmp",
            r"C;\a.tmp",
            r"C:/a.tmp",
            r"\\?\",
            r"\\.\",
            r"\\?\UNC\",
            r"\\server",
            r"\\server\",
            r"\\\share\a.tmp",
            r"*\??\C:\a.tmp",
            r"\Windows\a.tmp",
            "relative.tmp",
        ] {
            let refused = resolved(unresolvable).expect_err(unresolvable);
            assert_eq!(refused.kind(), io::ErrorKind::InvalidData, "{unresolvable}");
        }
        // One entry that cannot be resolved makes the whole list unreadable.
        assert!(resolved("\\??\\C:\\a.tmp\0\0\\Device\\Unknown\\b.tmp\0\0").is_err());
    }

    /// The map of devices is asked for once, and only where an entry names
    /// a device; a map that cannot be had makes the list unreadable only
    /// where it is needed.
    #[test]
    fn devices_are_asked_for_once_and_only_where_needed() {
        assert!(win32_paths(&multi("\\??\\C:\\a.tmp\0\\Device\\Mup\\s\\h\\b\0"), unasked).is_ok());
        let asked = Cell::new(0);
        let counted = || {
            asked.set(asked.get() + 1);
            devices()
        };
        let paths = win32_paths(
            &multi("\\Device\\HarddiskVolume3\\a\0\\Device\\HarddiskVolume3\\b\0"),
            counted,
        )
        .expect("resolved");
        assert_eq!(paths.len(), 2);
        assert_eq!(asked.get(), 1);
        let failing = win32_paths(&multi("\\Device\\HarddiskVolume3\\a\0"), unasked);
        assert!(failing.is_err());
    }

    /// Paths are compared as Windows compares them: without regard to case,
    /// a character at a time (`ß` stays), through any of their prefixes and
    /// separators; a lone surrogate is compared as it is.
    #[test]
    fn paths_are_compared_as_windows_compares_them() {
        let key = |text: &str| path_key(&units(text));
        assert_eq!(key(r"\??\C:\Temp\nsa1.tmp"), units(r"C:\TEMP\NSA1.TMP"));
        assert_eq!(key(r"\\?\c:\temp\NSA1.tmp"), key(r"\??\C:\Temp\nsa1.tmp"));
        assert_eq!(key("C:/Temp/nsa1.tmp"), key(r"C:\Temp\nsa1.tmp"));
        assert_eq!(
            key(r"\??\UNC\Server\Share\x.tmp"),
            units(r"\\SERVER\SHARE\X.TMP")
        );
        assert_eq!(
            key(r"\\?\unc\server\share\x.tmp"),
            units(r"\\SERVER\SHARE\X.TMP")
        );
        assert_eq!(
            key(r"\\server\share\x.tmp\\"),
            units(r"\\SERVER\SHARE\X.TMP")
        );
        assert_eq!(key("C:\\Temp\\été.tmp"), units("C:\\TEMP\\ÉTÉ.TMP"));
        assert_eq!(key("C:\\Straße\\a.tmp"), units("C:\\STRAßE\\A.TMP"));
        assert_eq!(key("C:\\\u{1d41a}.tmp"), units("C:\\\u{1d41a}.TMP"));
        assert_eq!(key(r"\\"), Vec::<u16>::new());
        assert_ne!(key(r"C:\Temp\a.tmp"), key(r"C:\Temp\b.tmp"));
        // Two lone surrogates are two keys, and neither is the replacement
        // character.
        let lone = |unit: u16| path_key(&[u16::from(b'a'), unit]);
        assert_eq!(lone(0xD800), [u16::from(b'A'), 0xD800]);
        assert_ne!(lone(0xD800), lone(0xDC00));
        assert_ne!(lone(0xD800), key("a\u{fffd}"));
        assert_eq!(
            openable(&units(r"\??\C:\Temp\a.tmp")),
            PathBuf::from(r"\\?\C:\Temp\a.tmp")
        );
        assert_eq!(openable(&units("/tmp/a.tmp")), PathBuf::from("/tmp/a.tmp"));
    }

    /// A file is held by the list through its identity (another spelling, a
    /// short name) or its final path, which is listed or lies inside a
    /// listed folder; nothing is, by an empty list; an identity of which a
    /// part is unknown, without a final path, is held (fail closed), and so
    /// is a known one where the list names a folder.
    #[test]
    fn files_are_held_by_identity_or_path() {
        let paths = [units(r"\??\C:\Temp\nsa1.tmp"), units(r"\??\C:\gone.tmp")];
        let pending = Pending::of(&paths, |path| {
            (path == Path::new(r"\\?\C:\Temp\nsa1.tmp")).then_some(Identity {
                device: Some(1),
                inode: Some(5),
            })
        });
        assert!(!pending.is_empty());
        let identity = |device, inode| Identity { device, inode };
        let nowhere = || None;
        assert!(pending.holds(identity(Some(1), Some(5)), nowhere));
        assert!(!pending.holds(identity(Some(1), Some(6)), nowhere));
        assert!(pending.holds(identity(Some(1), None), nowhere));
        assert!(pending.holds(identity(None, Some(5)), nowhere));
        assert!(pending.holds(identity(None, None), nowhere));
        assert!(!pending.holds(identity(None, None), || Some(PathBuf::from(r"C:\kept.tmp"))));
        // A listed path resolved to its final path (an 8.3 short name, a
        // link) names that final path too.
        let resolved = Pending::resolved(
            &[units(r"\??\C:\PROGRA~1\App\lib.dll")],
            |_| None,
            |path| {
                (path == Path::new(r"\\?\C:\PROGRA~1\App\lib.dll"))
                    .then(|| PathBuf::from(r"\\?\C:\Program Files\App\lib.dll"))
            },
        );
        assert!(resolved.holds(identity(None, None), || Some(PathBuf::from(
            r"C:\Program Files\App\LIB.DLL"
        ))));
        assert!(resolved.holds(identity(None, None), || Some(PathBuf::from(
            r"C:\PROGRA~1\App\lib.dll"
        ))));
        assert!(
            pending.holds(identity(Some(2), Some(9)), || Some(PathBuf::from(
                r"c:\gone.TMP"
            )))
        );
        assert!(
            !pending.holds(identity(Some(2), Some(9)), || Some(PathBuf::from(
                r"c:\kept.tmp"
            )))
        );
        // The final path is asked for only where the list holds something.
        let calls = Cell::new(0);
        let ask = || {
            calls.set(calls.get() + 1);
            None
        };
        assert!(!Pending::none().holds(identity(Some(1), Some(5)), ask));
        assert_eq!(calls.get(), 0, "an empty list asks for no path");
        assert!(!pending.holds(identity(Some(3), Some(3)), ask));
        assert_eq!(calls.get(), 1);
        assert!(Pending::none().is_empty());
    }

    /// A folder on the list holds every file inside it, by path, at any
    /// depth, and nothing beside it; and where a file's final path cannot be
    /// had, a list that names a folder holds it whatever its identity (fail
    /// closed), as one that names none does not.
    #[test]
    fn listed_folders_hold_their_contents() {
        let folder = Identity {
            device: Some(1),
            inode: Some(40),
        };
        let pending = Pending::examined(
            &[units(r"\\?\C:\Staged")],
            |_| Some((folder, true)),
            |_| None,
        );
        let file = Identity {
            device: Some(1),
            inode: Some(41),
        };
        let at = |path: &'static str| move || Some(PathBuf::from(path));
        assert!(pending.holds(file, at(r"C:\Staged")));
        assert!(pending.holds(file, at(r"C:\Staged\lib.dll")));
        assert!(pending.holds(file, at(r"c:\staged\deep\er\lib.dll")));
        assert!(!pending.holds(file, at(r"C:\StagedOther\lib.dll")));
        assert!(!pending.holds(file, at(r"C:\Stage")));
        assert!(pending.holds(file, || None), "a listed folder: fail closed");
        let files = Pending::examined(
            &[units(r"\\?\C:\a.tmp")],
            |_| Some((folder, false)),
            |_| None,
        );
        assert!(!files.holds(file, || None), "no listed folder");
        assert!(files.holds(folder, || None), "by its own identity");
        assert_eq!(
            Pending::examined(&[units(r"\\?\C:\x")], |_| None, |_| None),
            Pending::of(&[units(r"\\?\C:\x")], |_| None)
        );
    }

    /// A listed path is examined through the backend: a folder is one, a
    /// file is not, and what is not there gives nothing.
    #[test]
    fn listed_paths_are_examined() {
        use crate::remove_empty::portable::PortableBackend;
        let dir = tempfile::tempdir().expect("a temporary directory");
        let file = dir.path().join("a.tmp");
        std::fs::write(&file, b"").expect("create a file");
        let (folder, is_folder) = examination(&PortableBackend, dir.path()).expect("a folder");
        assert!(is_folder);
        let (identity, is_file_a_folder) = examination(&PortableBackend, &file).expect("a file");
        assert!(!is_file_a_folder);
        assert_eq!(
            identity,
            PortableBackend.stat_path(&file).expect("stat").identity()
        );
        assert_eq!(
            folder,
            PortableBackend
                .stat_path(dir.path())
                .expect("stat")
                .identity()
        );
        assert_eq!(
            examination(&PortableBackend, &dir.path().join("missing")),
            None
        );
    }

    /// An absent list is empty, and ages are reckoned by the modification
    /// time; a list that cannot be read, or that holds an entry that cannot
    /// be resolved, is empty too, but ages are then reckoned by the newest
    /// time and the unsafe option is suspended (fail closed); a list read
    /// is examined through the backend.
    #[test]
    fn lists_are_prepared_or_fall_back() {
        use crate::remove_empty::portable::PortableBackend;
        assert_eq!(
            prepare(&PortableBackend, || Ok(None)),
            (Pending::none(), AgeBy::Modified)
        );
        assert_eq!(
            prepare(&PortableBackend, || Err(io::Error::other("denied"))),
            (Pending::none(), AgeBy::Newest)
        );
        assert_eq!(
            prepare_with(
                &PortableBackend,
                || Ok(Some(multi("\\Device\\Floppy0\\a.tmp\0\0"))),
                devices
            ),
            (Pending::none(), AgeBy::Newest)
        );
        assert_eq!(
            prepare_with(
                &PortableBackend,
                || Ok(Some(multi("\\Device\\HarddiskVolume3\\a.tmp\0\0"))),
                unasked
            ),
            (Pending::none(), AgeBy::Newest)
        );
        let dir = tempfile::tempdir().expect("a temporary directory");
        let file = dir.path().join("nsa1.tmp");
        std::fs::write(&file, b"").expect("create a file");
        // Written as the list writes it on Unix too: the path after the
        // prefix of the NT namespace, which is removed to examine it.
        let mut value = units(r"*1\??\");
        value.extend(file.as_os_str().to_string_lossy().encode_utf16());
        value.extend([0, 0, 0]);
        let (pending, by) = prepare(&PortableBackend, || Ok(Some(value)));
        assert_eq!(by, AgeBy::Modified);
        let identity = PortableBackend.stat_path(&file).expect("stat").identity();
        #[cfg(not(windows))]
        assert!(
            !pending.holds(identity, || None),
            "a Unix path is not opened verbatim"
        );
        // On Windows the path-based backend gives no identity: with no final
        // path either, the file cannot be told from a listed one, and is
        // taken to be listed (it fails closed).
        #[cfg(windows)]
        assert!(pending.holds(identity, || None), "fails closed");
        assert!(pending.holds(identity, || Some(file.clone())));
        #[cfg(not(windows))]
        {
            assert!(matches!(read_here(), Ok(None)));
            assert_eq!(devices_here().expect("no devices"), Devices::new());
        }
    }

    /// The system's own list, read from the registry as every judgement of
    /// a file on disk reads it (Windows alone; nothing is written: the values
    /// are usually absent, and only an administrator may write them): both
    /// values are readable without privilege, every entry resolves, and the
    /// temporary folder of the test is on none of it.
    #[cfg(windows)]
    #[test]
    fn the_systems_list_is_read_from_the_registry() {
        use crate::remove_empty::portable::PortableBackend;
        let value = read_here().expect("the session manager's key is readable by every user");
        // Resolved whether or not the values are there (an absent list is an
        // empty one), so that the test runs alike on every machine.
        let paths = win32_paths(value.as_deref().unwrap_or_default(), devices_here)
            .expect("every entry resolves");
        let (pending, by) = prepare(&PortableBackend, || Ok(value.clone()));
        assert_eq!(by, AgeBy::Modified);
        assert_eq!(pending.is_empty(), paths.is_empty());
        let dir = tempfile::tempdir().expect("a temporary directory");
        let file = dir.path().join("a.temp");
        std::fs::write(&file, b"").expect("create a file");
        let identity = crate::remove_empty::identity_at(&file).expect("its identity");
        assert!(
            !pending.holds(identity, || std::fs::canonicalize(&file).ok()),
            "a file just made is on no list"
        );
        // The device of the system's drive maps to that drive.
        let map = devices_here().expect("the map of devices");
        let drive = std::env::var("SystemDrive").expect("Windows sets SystemDrive");
        assert!(
            map.iter()
                .any(|(_, name)| String::from_utf16_lossy(name).eq_ignore_ascii_case(&drive)),
            "{drive} in the map of devices"
        );
    }
}
