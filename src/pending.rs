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
//!   share; `\Device\NAME\…` a device, which is mapped to every drive and
//!   every volume name that stands for it (`QueryDosDeviceW`, asked for only
//!   where an entry needs it): the entry names a file through each, and a
//!   device that no name, or a malformed volume name, stands for cannot be
//!   resolved (review 2, item 1). A Win32 path (`C:\…`, `\\?\…`, `\\.\…`
//!   and a share's `\\server\share\…`) is taken as written, verbatim: its
//!   `..`, and its trailing dots and spaces, are kept, and the file of that
//!   exact name is kept. No program that asks the system to queue an
//!   operation writes one, and the session manager acts on none, so keeping
//!   such a file only keeps more (it is fail-safe; review 2, item 6). Off
//!   Windows, where no system keeps the list and only the tests give one, an
//!   absolute path (`/…`) is taken as written.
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
//! as NTFS compares names, by their UTF-16 units (a lone surrogate is
//! compared as it is, finding PY-F4), each in upper case by NTFS's own
//! table of Windows 7 and later ([`UPCASE`]; review 2, item 2: one fixed
//! table in both languages). A file of
//! which neither the identity nor the final path can be had is taken to be
//! listed; and one whose final path cannot be had, where the list names a
//! folder, too ([`Pending::holds`]: it fails closed).
//!
//! Paths are compared final on both sides, whatever form either is written
//! in: `MoveFileEx` writes an entry as its caller spelled it, 8.3 short
//! names included (installers use them), and a target may be given so. A
//! file's side is its final path, read back from its folder's handle (or
//! made canonical); a listed path's side is its final path too, wherever it
//! can be had: the path itself made canonical, or, where it is not there, its
//! nearest folder that is, the rest of the path joined to it as written
//! (`C:\PROGRA~1\App\new.dll`, not yet there, is listed as `C:\Program
//! Files\App\new.dll` too). Each listed path is resolved so, the file of a
//! known identity too: a file put in its place later, under the same name,
//! is another identity, which its final path alone shows to be listed (the
//! continuous integration of the second hostile review of 0.4.0 ran under a
//! folder spelled `RUNNER~1`, and a listed file that its identity did not
//! settle went). What cannot be resolved is a final component that is an
//! 8.3 short name of a file not yet there: no file has that short name yet.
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
/// them: pairs of a device's path (`\Device\HarddiskVolume3`), as
/// [`device_key`] compares it, and a drive (`C:`) or a volume name
/// (`Volume{…}`) that stands for it, several names to a device where
/// several stand for it (see `windows_info::device_map`).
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
    /// (`None`: it is not there) and resolved through `canonical` (see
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
            |path| {
                identity(path)
                    .map(|found| (found, false))
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
            },
            canonical,
        )
    }

    /// The list of the paths `paths` (Win32 paths, or NT paths in the form
    /// `\??\…`), each examined through `examine` (its identity, and whether
    /// it is a folder) and resolved through `canonical` to its final path
    /// (see [`final_of`]: the path itself, or, where it is not there, its
    /// nearest folder that is, the rest joined to it), whose key is kept
    /// beside the key of the path as listed: a list that names a file by an
    /// 8.3 short name, or through a link, then names its final path too,
    /// which every judgement compares a file's final path with where the
    /// file's identity does not settle it (see the module docs).
    ///
    /// A path that is not there (`NotFound`, `NotADirectory`) holds nothing
    /// now; one that cannot be examined otherwise (a denial, say) may be a
    /// folder, which would hold every file inside it, and is taken for one
    /// (review 2, item 4: it fails closed). A file whose identity is wholly
    /// known is held by that identity, whatever name reaches it, but its
    /// final path is asked for too, as every listed path's is: a file put in
    /// its place later, under the listed name, has another identity, and only
    /// its final path shows that the list names it (the continuous
    /// integration of the second hostile review of 0.4.0; this gives up the
    /// saving of review 2, item 8, one look at each listed file, for one
    /// look more, at a list that holds a handful of entries).
    pub(crate) fn examined(
        paths: &[Vec<u16>],
        mut examine: impl FnMut(&Path) -> io::Result<(Identity, bool)>,
        mut canonical: impl FnMut(&Path) -> Option<PathBuf>,
    ) -> Self {
        let mut pending = Self::none();
        for path in paths {
            let openable = openable(path);
            match examine(&openable) {
                Ok((found, folder)) => {
                    pending.identities.push(found);
                    pending.folders |= folder;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) => {}
                Err(_) => pending.folders = true,
            }
            if let Some(resolved) = final_of(&openable, &mut canonical) {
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
    /// final path, compared as NTFS compares names, which is listed or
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

/// The Win32 paths, in their verbatim form (`\\?\…`), of the entry
/// `entry` (its markers removed), with the map of devices `devices` (empty
/// where no entry needed it; see the module docs): one path, but for an
/// entry through a device, which has one through every drive and every
/// volume name that stands for that device (review 2, item 1: a file is
/// held if any of them names it). An entry of no form that can be resolved,
/// one through a device that no name stands for, and one through a device
/// that a malformed volume name stands for, are errors.
fn win32_path(entry: &[u16], devices: &Devices) -> io::Result<Vec<Vec<u16>>> {
    if let Some(path) = written_path(entry) {
        return Ok(vec![path]);
    }
    let verbatim = |rest: &[u16]| {
        verbatim_of(rest)
            .map(|path| vec![path])
            .ok_or_else(|| unresolvable(entry))
    };
    for namespace in [r"\??\", r"\DosDevices\", r"\GLOBAL??\"] {
        if let Some(rest) = strip_ascii_prefix(entry, namespace) {
            return verbatim(rest);
        }
    }
    if let Some(share) = strip_ascii_prefix(entry, r"\Device\Mup\") {
        return verbatim(&[units(r"UNC\").as_slice(), share].concat());
    }
    let Some(rest) = strip_ascii_prefix(entry, r"\Device\") else {
        return Err(unresolvable(entry));
    };
    let end = rest
        .iter()
        .position(|&unit| unit == BACKSLASH)
        .unwrap_or(rest.len());
    let device = device_key(&entry[..r"\Device\".len() + end]);
    let tail = &rest[end..];
    let tail = if tail.is_empty() {
        &[BACKSLASH][..]
    } else {
        tail
    };
    let names: Vec<&Vec<u16>> = devices
        .iter()
        .filter(|(key, _)| end > 0 && *key == device)
        .map(|(_, name)| name)
        .collect();
    if names.is_empty()
        || names
            .iter()
            .any(|name| is_volume(name) && !well_formed_volume(name))
    {
        return Err(unresolvable(entry));
    }
    Ok(names
        .into_iter()
        .map(|name| [units(r"\\?\").as_slice(), name, tail].concat())
        .collect())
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
        paths.extend(win32_path(&entry, &map)?);
    }
    Ok(paths)
}

/// The key that a path is compared by, as NTFS compares names: its
/// separators made `\`, a prefix of the NT namespace of DOS devices
/// (`\??\`, `\DosDevices\`, `\GLOBAL??\`, as the Python package reads them)
/// or the verbatim one (`\\?\`) removed, `UNC\` after it made the `\\` of a share,
/// trailing `\` removed, and every UTF-16 unit in upper case by NTFS's own
/// table (see [`UPCASE`]: one unit for one, so `ß` stays `ß`, and a lone
/// surrogate stays as it is; finding PY-F4, and review 2, item 2: the two
/// languages key alike). The key is the UTF-16 units, compared unit for
/// unit.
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
    let rest = [r"\??\", r"\DosDevices\", r"\GLOBAL??\", r"\\?\"]
        .into_iter()
        .find_map(|prefix| strip_ascii_prefix(&text, prefix));
    let plain = match rest {
        Some(rest) => match strip_ascii_prefix(rest, r"UNC\") {
            Some(share) => [units(r"\\").as_slice(), share].concat(),
            None => rest.to_vec(),
        },
        None => text,
    };
    device_key(&plain)
}

// --- The table of upper cases of NTFS ------------------------------------------------

/// The rows from which [`UPCASE`] is built, as ntfs-3g reconstructs NTFS's
/// table of upper cases (`$UpCase`) in `libntfs-3g/unistr.c`
/// (`ntfs_upcase_table_build`, GNU GPL version 2 or later), the rows of
/// Windows 7 included: the table that Windows 8 and later write too (ntfs-3g
/// gives its MD5 sum, `7ff498a44e45e77374cc7c962b1b92f2`, which the table
/// built from these rows has). Generated, with the rows of the Python
/// package, by `.agent/scripts/upcase-table.py` from unistr.c, which checks
/// the sums of the tables of Windows XP, Vista and 8. Runs: `(first, end,
/// add)`, each unit from `first` up to `end` (excluded) shifted by `add`.
const UPCASE_RUNS: [(u16, u16, i32); 39] = [
    (0x61, 0x7b, -0x20),
    (0x451, 0x45d, -0x50),
    (0x1f70, 0x1f72, 0x4a),
    (0xe0, 0xf7, -0x20),
    (0x45e, 0x460, -0x50),
    (0x1f72, 0x1f76, 0x56),
    (0xf8, 0xff, -0x20),
    (0x561, 0x587, -0x30),
    (0x1f76, 0x1f78, 0x64),
    (0x256, 0x258, -0xcd),
    (0x1f00, 0x1f08, 0x8),
    (0x1f78, 0x1f7a, 0x80),
    (0x28a, 0x28c, -0xd9),
    (0x1f10, 0x1f16, 0x8),
    (0x1f7a, 0x1f7c, 0x70),
    (0x3ac, 0x3ad, -0x26),
    (0x1f20, 0x1f28, 0x8),
    (0x1f7c, 0x1f7e, 0x7e),
    (0x3ad, 0x3b0, -0x25),
    (0x1f30, 0x1f38, 0x8),
    (0x1fb0, 0x1fb2, 0x8),
    (0x3b1, 0x3c2, -0x20),
    (0x1f40, 0x1f46, 0x8),
    (0x1fd0, 0x1fd2, 0x8),
    (0x3c2, 0x3c3, -0x1f),
    (0x1f51, 0x1f52, 0x8),
    (0x1fe0, 0x1fe2, 0x8),
    (0x3c3, 0x3cc, -0x20),
    (0x1f53, 0x1f54, 0x8),
    (0x1fe5, 0x1fe6, 0x7),
    (0x3cc, 0x3cd, -0x40),
    (0x1f55, 0x1f56, 0x8),
    (0x2170, 0x2180, -0x10),
    (0x3cd, 0x3cf, -0x3f),
    (0x1f57, 0x1f58, 0x8),
    (0x24d0, 0x24ea, -0x1a),
    (0x430, 0x450, -0x20),
    (0x1f60, 0x1f68, 0x8),
    (0xff41, 0xff5b, -0x20),
];

/// Pairs of the table: `(first, last)`, each unit from `first` up to `last`
/// (excluded), two at a time, the upper case of the unit after it (see
/// [`UPCASE_RUNS`]).
const UPCASE_PAIRS: [(u16, u16); 24] = [
    (0x100, 0x12f),
    (0x1a0, 0x1a6),
    (0x3e2, 0x3ef),
    (0x4cb, 0x4cc),
    (0x132, 0x137),
    (0x1b3, 0x1b7),
    (0x460, 0x481),
    (0x4d0, 0x4eb),
    (0x139, 0x149),
    (0x1cd, 0x1dd),
    (0x490, 0x4bf),
    (0x4ee, 0x4f5),
    (0x14a, 0x178),
    (0x1de, 0x1ef),
    (0x4bf, 0x4bf),
    (0x4f8, 0x4f9),
    (0x179, 0x17e),
    (0x1f4, 0x1f5),
    (0x4c1, 0x4c4),
    (0x1e00, 0x1e95),
    (0x18b, 0x18b),
    (0x1fa, 0x218),
    (0x4c7, 0x4c8),
    (0x1ea0, 0x1ef9),
];

/// Single units of the table: `(unit, upper)` (see [`UPCASE_RUNS`]).
const UPCASE_SINGLES: [(u16, u16); 31] = [
    (0xff, 0x178),
    (0x1ad, 0x1ac),
    (0x1f3, 0x1f1),
    (0x269, 0x196),
    (0x183, 0x182),
    (0x1b0, 0x1af),
    (0x253, 0x181),
    (0x26f, 0x19c),
    (0x185, 0x184),
    (0x1b9, 0x1b8),
    (0x254, 0x186),
    (0x272, 0x19d),
    (0x188, 0x187),
    (0x1bd, 0x1bc),
    (0x259, 0x18f),
    (0x275, 0x19f),
    (0x18c, 0x18b),
    (0x1c6, 0x1c4),
    (0x25b, 0x190),
    (0x283, 0x1a9),
    (0x192, 0x191),
    (0x1c9, 0x1c7),
    (0x260, 0x193),
    (0x288, 0x1ae),
    (0x199, 0x198),
    (0x1cc, 0x1ca),
    (0x263, 0x194),
    (0x292, 0x1b7),
    (0x1a8, 0x1a7),
    (0x1dd, 0x18e),
    (0x268, 0x197),
];

/// The changes of Windows Vista and 7 (see [`UPCASE_RUNS`]): `(first, last,
/// add, step)`, each unit from `first` up to `last` (included), `step` at a
/// time, shifted by `add`, in their order.
const UPCASE_LATER: [(u16, u16, i32, u16); 64] = [
    (0x37b, 0x37d, 0x82, 0x1),
    (0x1f80, 0x1f87, 0x8, 0x1),
    (0x1f90, 0x1f97, 0x8, 0x1),
    (0x1fa0, 0x1fa7, 0x8, 0x1),
    (0x2c30, 0x2c5e, -0x30, 0x1),
    (0x2d00, 0x2d25, -0x1c60, 0x1),
    (0x2c68, 0x2c6c, -0x1, 0x2),
    (0x219, 0x21f, -0x1, 0x2),
    (0x223, 0x233, -0x1, 0x2),
    (0x247, 0x24f, -0x1, 0x2),
    (0x3d9, 0x3e1, -0x1, 0x2),
    (0x48b, 0x48f, -0x1, 0x2),
    (0x4fb, 0x513, -0x1, 0x2),
    (0x2c81, 0x2ce3, -0x1, 0x2),
    (0x3f8, 0x3fb, -0x1, 0x3),
    (0x4c6, 0x4ce, -0x1, 0x4),
    (0x23c, 0x242, -0x1, 0x6),
    (0x4ed, 0x4f7, -0x1, 0xa),
    (0x450, 0x45d, -0x50, 0xd),
    (0x2c61, 0x2c76, -0x1, 0x15),
    (0x1fcc, 0x1ffc, -0x9, 0x30),
    (0x180, 0x180, 0xc3, 0x1),
    (0x195, 0x195, 0x61, 0x1),
    (0x19a, 0x19a, 0xa3, 0x1),
    (0x19e, 0x19e, 0x82, 0x1),
    (0x1bf, 0x1bf, 0x38, 0x1),
    (0x1f9, 0x1f9, -0x1, 0x1),
    (0x23a, 0x23a, 0x2a2b, 0x1),
    (0x23e, 0x23e, 0x2a28, 0x1),
    (0x26b, 0x26b, 0x29f7, 0x1),
    (0x27d, 0x27d, 0x29e7, 0x1),
    (0x280, 0x280, -0xda, 0x1),
    (0x289, 0x289, -0x45, 0x1),
    (0x28c, 0x28c, -0x47, 0x1),
    (0x3f2, 0x3f2, 0x7, 0x1),
    (0x4cf, 0x4cf, -0xf, 0x1),
    (0x1d7d, 0x1d7d, 0xee6, 0x1),
    (0x1fb3, 0x1fb3, 0x9, 0x1),
    (0x214e, 0x214e, -0x1c, 0x1),
    (0x2184, 0x2184, -0x1, 0x1),
    (0x23a, 0x23e, 0x0, 0x4),
    (0x250, 0x250, 0x2a1f, 0x2),
    (0x251, 0x251, 0x2a1c, 0x2),
    (0x271, 0x271, 0x29fd, 0x2),
    (0x371, 0x373, -0x1, 0x2),
    (0x377, 0x377, -0x1, 0x2),
    (0x3c2, 0x3c2, 0x0, 0x2),
    (0x3d7, 0x3d7, -0x8, 0x2),
    (0x515, 0x523, -0x1, 0x2),
    (0x1d79, 0x1d79, -0x75fc, 0x2),
    (0x1efb, 0x1eff, -0x1, 0x2),
    (0x1fc3, 0x1ff3, 0x9, 0x30),
    (0x1fcc, 0x1ffc, 0x0, 0x30),
    (0x2c65, 0x2c65, -0x2a2b, 0x2),
    (0x2c66, 0x2c66, -0x2a28, 0x2),
    (0x2c73, 0x2c73, -0x1, 0x2),
    (0xa641, 0xa65f, -0x1, 0x2),
    (0xa663, 0xa66d, -0x1, 0x2),
    (0xa681, 0xa697, -0x1, 0x2),
    (0xa723, 0xa72f, -0x1, 0x2),
    (0xa733, 0xa76f, -0x1, 0x2),
    (0xa77a, 0xa77c, -0x1, 0x2),
    (0xa77f, 0xa787, -0x1, 0x2),
    (0xa78c, 0xa78c, -0x1, 0x2),
];

/// `unit` shifted by `add`, within the 16 bits of a unit (ntfs-3g's rows
/// rely on that truncation once: `-0x75fc` stands for `0x8a04`).
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "a unit is shifted within its 16 bits, as ntfs-3g shifts it"
)]
const fn shifted(unit: usize, add: i32) -> u16 {
    ((unit as i32 + add) & 0xFFFF) as u16
}

/// The table of upper cases built from its rows (see [`UPCASE_RUNS`]), at
/// compile time: each unit its own upper case, then the runs, the pairs,
/// the single units and the changes of Vista and 7, in that order, as
/// ntfs-3g builds it.
#[allow(
    clippy::cast_possible_truncation,
    reason = "every index is below 65,536, the size of the table"
)]
#[allow(
    clippy::large_stack_arrays,
    reason = "evaluated at compile time for the static UPCASE (and at run time by a test alone)"
)]
const fn upcase_table() -> [u16; 65_536] {
    let mut table = [0_u16; 65_536];
    let mut unit = 0;
    while unit < 65_536 {
        table[unit] = unit as u16;
        unit += 1;
    }
    let mut row = 0;
    while row < UPCASE_RUNS.len() {
        let (first, end, add) = UPCASE_RUNS[row];
        let mut unit = first as usize;
        while unit < end as usize {
            table[unit] = shifted(unit, add);
            unit += 1;
        }
        row += 1;
    }
    let mut row = 0;
    while row < UPCASE_PAIRS.len() {
        let (first, last) = UPCASE_PAIRS[row];
        let mut unit = first as usize;
        while unit < last as usize {
            table[unit + 1] = unit as u16;
            unit += 2;
        }
        row += 1;
    }
    let mut row = 0;
    while row < UPCASE_SINGLES.len() {
        let (unit, upper) = UPCASE_SINGLES[row];
        table[unit as usize] = upper;
        row += 1;
    }
    let mut row = 0;
    while row < UPCASE_LATER.len() {
        let (first, last, add, step) = UPCASE_LATER[row];
        let mut unit = first as usize;
        while unit <= last as usize {
            table[unit] = shifted(unit, add);
            unit += step as usize;
        }
        row += 1;
    }
    table
}

/// NTFS's table of upper cases (`$UpCase`) of Windows 7 and later, by which
/// NTFS compares names: one UTF-16 unit for one, the units of a surrogate
/// pair, and a lone surrogate, each their own (review 2, item 2: one fixed
/// table, the same in both languages, rather than the Unicode version of
/// either). Volumes formatted by an earlier Windows keep an earlier table,
/// which differs in a few hundred rarely used characters.
static UPCASE: [u16; 65_536] = upcase_table();

/// `units` in upper case as NTFS compares names (see [`UPCASE`]).
pub(crate) fn fold(units: &[u16]) -> Vec<u16> {
    units
        .iter()
        .map(|&unit| UPCASE[usize::from(unit)])
        .collect()
}

/// The key that a device's path is compared by (a target of
/// `QueryDosDeviceW`, or the device of an entry): its trailing separators
/// removed, in upper case as NTFS compares names; no prefix is removed.
pub(crate) fn device_key(path: &[u16]) -> Vec<u16> {
    let end = path
        .iter()
        .rposition(|&unit| unit != BACKSLASH)
        .map_or(0, |last| last + 1);
    fold(&path[..end])
}

/// Whether the DOS device name `name` is a volume's (`Volume{`, as Windows
/// names its volumes), well formed or not.
pub(crate) fn is_volume(name: &[u16]) -> bool {
    name.starts_with(&units("Volume{"))
}

/// Whether the volume name `name` is well formed: `Volume{`, a GUID in its
/// registry form (8, 4, 4, 4 and 12 hexadecimal digits, in either case,
/// joined by `-`), `}`. A malformed one cannot be reached as a volume, so an
/// entry through its device cannot be resolved (it fails closed).
pub(crate) fn well_formed_volume(name: &[u16]) -> bool {
    let Some(guid) = name
        .strip_prefix(units("Volume{").as_slice())
        .and_then(|rest| rest.strip_suffix(&[u16::from(b'}')]))
    else {
        return false;
    };
    let hex = |unit: &u16| u8::try_from(*unit).is_ok_and(|byte| byte.is_ascii_hexdigit());
    let mut groups = guid.split(|&unit| unit == u16::from(b'-'));
    [8, 4, 4, 4, 12].into_iter().all(|length| {
        groups
            .next()
            .is_some_and(|group| group.len() == length && group.iter().all(hex))
    }) && groups.next().is_none()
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

/// The final path of the listed path `path`, through `canonical`: the path
/// itself made canonical, or, where it cannot be (it is not there yet, or
/// cannot be opened), its nearest folder that can be, the rest of the path
/// joined to it as written; `None` where nothing of it can be. So a short
/// name, or a link, in the folders above a file not yet there is resolved
/// all the same (see the module docs); the final component of such a file
/// stays as written.
fn final_of(path: &Path, canonical: &mut impl FnMut(&Path) -> Option<PathBuf>) -> Option<PathBuf> {
    path.ancestors()
        .filter(|ancestor| !ancestor.as_os_str().is_empty())
        .find_map(|ancestor| {
            let resolved = canonical(ancestor)?;
            // An ancestor begins the path, so the rest is what follows it
            // (empty for the path itself).
            let rest = path.strip_prefix(ancestor).unwrap_or(Path::new(""));
            Some(if rest.as_os_str().is_empty() {
                resolved
            } else {
                resolved.join(rest)
            })
        })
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
    let pending = Pending::examined(&paths, |path| examination(backend, path), canonical);
    (pending, AgeBy::Modified)
}

/// The final path of what the listed path `path` names, links and short
/// names resolved, where it can be had.
pub(crate) fn canonical(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok()
}

/// What `backend` says of the listed path `path`: its identity, and whether
/// it is a folder; the failure of the look where it cannot be examined.
fn examination<B: Backend>(backend: &B, path: &Path) -> io::Result<(Identity, bool)> {
    backend
        .stat_path(path)
        .map(|meta| (meta.identity(), meta.kind == FileKind::Directory))
}

/// The value of the list as every judgement of a file on disk reads it,
/// once per call: the system's (see [`read_system`]).
#[cfg(not(test))]
pub(crate) fn read_here() -> io::Result<Option<Vec<u16>>> {
    read_system()
}

/// The value of the list as every judgement of a file on disk reads it, in
/// the crate's own tests: none (both values absent, as on most machines:
/// nothing is listed, ages are reckoned from the modification time, and
/// the unsafe option is in force), unless the thread reads the system's
/// own while a [`SystemList`] lives. What the machine's list holds is its
/// state, which its own services change while the tests run (a list that
/// names a folder above a test's tree holds the whole tree; one that cannot
/// be read reckons every age from the newest of a file's times and suspends
/// the unsafe option): no outcome of a test may depend on it, and a test
/// that means another list gives it (`prepare` with the value it means, or
/// a walk's `run_listed`). The programs, the integration tests and the
/// examples of the documentation build the crate without `cfg(test)`, and
/// read the system's.
#[cfg(test)]
pub(crate) fn read_here() -> io::Result<Option<Vec<u16>>> {
    if SYSTEM_LIST.get() {
        read_system()
    } else {
        Ok(None)
    }
}

#[cfg(test)]
thread_local! {
    /// Whether the crate's tests on this thread read the system's own list
    /// (see [`read_here`] and [`SystemList`]); false, the list empty, by
    /// default, on every thread, those that a test starts included.
    static SYSTEM_LIST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While it lives, the crate's tests on the thread that made it read the
/// system's own list of reboot operations (the registry of Windows), as the
/// programs do, rather than none (see [`read_here`]). Taken only by the
/// tests that prove the reading against the live registry, which assert
/// only what holds on any machine (a value or none, or a failure to read
/// it, and what follows from whichever it is), never what the list holds.
/// Dropped, it restores what the thread read before.
#[cfg(test)]
#[must_use = "the system's list is read only while the guard lives"]
pub(crate) struct SystemList {
    /// What the thread read before the guard was made.
    previous: bool,
}

#[cfg(test)]
impl SystemList {
    /// Reads the system's own list on this thread until the guard is
    /// dropped.
    pub(crate) fn read() -> Self {
        Self {
            previous: SYSTEM_LIST.replace(true),
        }
    }
}

#[cfg(test)]
impl Drop for SystemList {
    fn drop(&mut self) {
        SYSTEM_LIST.set(self.previous);
    }
}

/// The value as this platform reads it: on Windows, the registry's two
/// values, merged (see `remove_empty::windows::pending_value`).
#[cfg(windows)]
fn read_system() -> io::Result<Option<Vec<u16>>> {
    crate::remove_empty::pending_value()
}

/// The value as this platform reads it: no other platform has the list, so
/// none, and nothing is read.
#[cfg(not(windows))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is that of the Windows function, which can fail"
)]
const fn read_system() -> io::Result<Option<Vec<u16>>> {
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

    /// Paths are compared as NTFS compares names: in upper case by its
    /// table, a unit at a time (`ß` stays), through any of their prefixes
    /// and separators; a lone surrogate is compared as it is.
    #[test]
    fn paths_are_compared_as_windows_compares_them() {
        let key = |text: &str| path_key(&units(text));
        assert_eq!(key(r"\??\C:\Temp\nsa1.tmp"), units(r"C:\TEMP\NSA1.TMP"));
        assert_eq!(key(r"\\?\c:\temp\NSA1.tmp"), key(r"\??\C:\Temp\nsa1.tmp"));
        assert_eq!(
            key(r"\DosDevices\C:\Temp\nsa1.tmp"),
            key(r"\??\C:\Temp\nsa1.tmp")
        );
        assert_eq!(key(r"\global??\UNC\s\h\x"), units(r"\\S\H\X"));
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
        let pending =
            Pending::examined(&[units(r"\\?\C:\Staged")], |_| Ok((folder, true)), |_| None);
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
        let files = Pending::examined(&[units(r"\\?\C:\a.tmp")], |_| Ok((folder, false)), |_| None);
        assert!(!files.holds(file, || None), "no listed folder");
        assert!(files.holds(folder, || None), "by its own identity");
        assert_eq!(
            Pending::examined(&[units(r"\\?\C:\x")], |_| Err(absent()), |_| None),
            Pending::of(&[units(r"\\?\C:\x")], |_| None)
        );
    }

    /// The failure of a look at a path that is not there.
    fn absent() -> io::Error {
        io::Error::from(io::ErrorKind::NotFound)
    }

    /// A listed path that is not there holds nothing now; one that cannot
    /// be examined otherwise (a denial) may be a folder, and a file whose
    /// final path cannot be had is then held whatever its identity (review
    /// 2, item 4: it fails closed).
    #[test]
    fn listed_paths_that_cannot_be_examined_may_be_folders() {
        let file = Identity {
            device: Some(1),
            inode: Some(41),
        };
        let listed = [units(r"\\?\C:\Staged")];
        for (failure, held) in [
            (io::ErrorKind::NotFound, false),
            (io::ErrorKind::NotADirectory, false),
            (io::ErrorKind::PermissionDenied, true),
        ] {
            let pending = Pending::examined(&listed, |_| Err(io::Error::from(failure)), |_| None);
            assert_eq!(pending.holds(file, || None), held, "{failure:?}");
            assert!(pending.holds(file, || Some(PathBuf::from(r"C:\Staged\x"))));
        }
    }

    /// Every listed path is made final, however its examination went: a
    /// file of known identity too, so that another file put in its place
    /// under the listed name, another identity, is held by its final path
    /// (the continuous integration of the second hostile review of 0.4.0
    /// ran under `RUNNER~1`, and such a file went); a folder, a file whose
    /// identity is not wholly known, one that is not there and one that
    /// cannot be examined alike. Each is asked once where it resolves.
    #[test]
    fn listed_paths_are_made_final() {
        let known = Identity {
            device: Some(1),
            inode: Some(2),
        };
        let unknown = Identity {
            device: Some(1),
            inode: None,
        };
        let replaced = Identity {
            device: Some(1),
            inode: Some(3),
        };
        for examined in [
            Ok((known, false)),
            Ok((known, true)),
            Ok((unknown, false)),
            Err(io::ErrorKind::NotFound),
            Err(io::ErrorKind::PermissionDenied),
        ] {
            let asked = Cell::new(0);
            let pending = Pending::examined(
                &[units(r"\\?\C:\PROGRA~1\a.tmp")],
                |_| examined.map_err(io::Error::from),
                |_| {
                    asked.set(asked.get() + 1);
                    Some(PathBuf::from(r"C:\Program Files\a.tmp"))
                },
            );
            assert_eq!(asked.get(), 1, "{examined:?}");
            let final_path = || Some(PathBuf::from(r"C:\Program Files\a.tmp"));
            assert!(pending.holds(UNKNOWN, final_path), "{examined:?}");
            assert!(pending.holds(replaced, final_path), "{examined:?}");
            assert!(
                !pending.holds(replaced, || Some(PathBuf::from(r"C:\Program Files\b.tmp"))),
                "{examined:?}"
            );
        }
    }

    /// A listed path that cannot be made canonical (not there yet) is made
    /// final through its nearest folder that can be, the rest joined to it
    /// as written: a short name in a folder above a file not yet there is
    /// resolved all the same, and a file arriving there later is held; a
    /// path nothing of which resolves keeps its key as written alone. Paths
    /// built on each platform's own separators, so that each platform's
    /// ancestors are walked.
    #[test]
    fn absent_paths_are_made_final_through_their_folders() {
        let short = Path::new("/").join("SHORTF~1");
        let long = Path::new("/").join("Short folder");
        let listed = short.join("sub").join("new.dll");
        let asked = std::cell::RefCell::new(Vec::new());
        let pending = Pending::examined(
            &[units_of(&listed)],
            |_| Err(absent()),
            |path| {
                asked.borrow_mut().push(path.to_path_buf());
                (path == short).then(|| long.clone())
            },
        );
        assert_eq!(
            *asked.borrow(),
            [listed.clone(), short.join("sub"), short.clone()]
        );
        let arrived = || Some(long.join("sub").join("new.dll"));
        assert!(pending.holds(
            Identity {
                device: Some(1),
                inode: Some(9)
            },
            arrived
        ));
        assert!(!pending.holds(
            Identity {
                device: Some(1),
                inode: Some(9)
            },
            || Some(long.join("sub").join("other.dll"))
        ));
        // Nothing resolves: the key as written alone, every ancestor asked.
        let nowhere = Pending::examined(&[units_of(&listed)], |_| Err(absent()), |_| None);
        assert!(nowhere.holds(
            Identity {
                device: Some(1),
                inode: Some(9)
            },
            || Some(listed.clone())
        ));
        assert!(!nowhere.holds(
            Identity {
                device: Some(1),
                inode: Some(9)
            },
            arrived
        ));
    }

    /// The table of upper cases is NTFS's of Windows 7 and later: its 65,536
    /// units, little-endian, have the FNV-1a sum that the generator gives of
    /// the table whose MD5 sum is ntfs-3g's for Windows 8 (the Python
    /// package's test checks both sums of its own table); one unit for one,
    /// with the folds of ntfs-3g's rows (the iota subscripts of Greek, the
    /// truncated row of 0x1d79), and none where the table has none (`ß`,
    /// the dotless `ı`, the final sigma, the surrogates).
    #[test]
    fn the_table_of_upper_cases_is_ntfs() {
        let mut sum: u64 = 0xcbf2_9ce4_8422_2325;
        for unit in UPCASE {
            for byte in unit.to_le_bytes() {
                sum = (sum ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        assert_eq!(sum, 0x48ed_4531_e939_9927);
        // Built at run time too, as at compile time (so that the builder's
        // lines are measured as run).
        assert_eq!(upcase_table(), UPCASE);
        for (unit, upper) in [
            (0x61, 0x41),
            (0xdf, 0xdf),
            (0xff, 0x178),
            (0x131, 0x131),
            (0x101, 0x100),
            (0x1f80, 0x1f88),
            (0x1fb3, 0x1fbc),
            (0x1fcc, 0x1fcc),
            (0x3c2, 0x3c2),
            (0x3c3, 0x3a3),
            (0x450, 0x400),
            (0x1d79, 0xa77d),
            (0x2c30, 0x2c00),
            (0x1e9e, 0x1e9e),
            (0xff41, 0xff21),
            (0xd800, 0xd800),
        ] {
            assert_eq!(fold(&[unit]), [upper], "{unit:#x}");
        }
        assert_eq!(
            device_key(&units(r"\Device\HarddiskVolume11\\")),
            units(r"\DEVICE\HARDDISKVOLUME11")
        );
        assert_eq!(device_key(&units(r"\??\c:\x")), units(r"\??\C:\X"));
    }

    /// Volume names: a GUID in its registry form between `Volume{` and `}`,
    /// in either case, is well formed; anything else that begins `Volume{`
    /// is a volume's name, malformed.
    #[test]
    fn volume_names_are_well_formed_or_not() {
        let name = |text: &str| units(text);
        for good in [
            "Volume{01234567-89ab-cdef-0123-456789abcdef}",
            "Volume{01234567-89AB-CDEF-0123-456789ABCDEF}",
        ] {
            assert!(
                is_volume(&name(good)) && well_formed_volume(&name(good)),
                "{good}"
            );
        }
        for bad in [
            "Volume{}",
            "Volume{aaaa}",
            "Volume{bad\\x}",
            "Volume{01234567-89ab-cdef-0123-456789abcdeg}",
            "Volume{01234567-89ab-cdef-0123-456789abcdef-00}",
            "Volume{0123456789abcdef0123456789abcdef}",
            "Volume{01234567-89ab-cdef-0123-456789abcdef",
        ] {
            assert!(
                is_volume(&name(bad)) && !well_formed_volume(&name(bad)),
                "{bad}"
            );
        }
        assert!(!is_volume(&name("C:")) && !well_formed_volume(&name("C:")));
        assert!(!is_volume(&name(
            "volume{01234567-89ab-cdef-0123-456789abcdef}"
        )));
    }

    /// One device named by several drives, and by a well-formed volume name,
    /// is reached by each: an entry through it gives a path through every
    /// name, and a file is held if any names it; a device that a malformed
    /// volume name stands for, or that no name stands for, cannot be
    /// resolved (review 2, item 1).
    #[test]
    fn devices_named_by_several_names_resolve_to_each() {
        let volume = "Volume{01234567-89ab-cdef-0123-456789abcdef}";
        let several = || -> io::Result<Devices> {
            Ok(vec![
                (device_key(&units(r"\Device\HarddiskVolume3")), units("C:")),
                (device_key(&units(r"\Device\HarddiskVolume3\")), units("Q:")),
                (
                    device_key(&units(r"\Device\HarddiskVolume3")),
                    units(volume),
                ),
                (device_key(&units(r"\Device\HarddiskVolume5")), units("E:")),
                (
                    device_key(&units(r"\Device\HarddiskVolume5")),
                    units("Volume{aaaa}"),
                ),
            ])
        };
        let paths = win32_paths(
            &multi("*1\\Device\\HarddiskVolume3\\Temp\\a.tmp\0\0"),
            several,
        )
        .expect("resolved");
        let texts: Vec<String> = paths
            .iter()
            .map(|path| String::from_utf16_lossy(path))
            .collect();
        assert_eq!(
            texts,
            [
                r"\\?\C:\Temp\a.tmp".to_owned(),
                r"\\?\Q:\Temp\a.tmp".to_owned(),
                format!(r"\\?\{volume}\Temp\a.tmp"),
            ]
        );
        let pending = Pending::of(&paths, |_| None);
        for path in [r"Q:\Temp\A.TMP", r"c:\temp\a.tmp"] {
            assert!(
                pending.holds(UNKNOWN, || Some(PathBuf::from(path))),
                "{path}"
            );
        }
        assert!(!pending.holds(UNKNOWN, || Some(PathBuf::from(r"D:\Temp\a.tmp"))));
        let malformed = win32_paths(&multi("\\Device\\HarddiskVolume5\\a.tmp\0"), several);
        assert_eq!(
            malformed.map_err(|error| error.kind()).err(),
            Some(io::ErrorKind::InvalidData)
        );
        let unnamed = win32_paths(&multi("\\Device\\HarddiskVolume9\\a.tmp\0"), several);
        assert!(unnamed.is_err());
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
            examination(&PortableBackend, &dir.path().join("missing"))
                .map_err(|error| error.kind()),
            Err(io::ErrorKind::NotFound)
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
        // The system's own reading, off Windows: none, on any machine.
        #[cfg(not(windows))]
        {
            let _system = SystemList::read();
            assert!(matches!(read_here(), Ok(None)));
            assert_eq!(devices_here().expect("no devices"), Devices::new());
        }
    }

    /// Every test sees the system's list empty unless it reads the system's
    /// own while a [`SystemList`] lives: both values absent, so that nothing
    /// is listed and ages are reckoned from the modification time, on every
    /// platform and every thread, those that a test starts while it reads
    /// the system's included; a guard restores, dropped, what its thread
    /// read before, nested or not.
    #[test]
    fn every_test_sees_the_list_empty() {
        assert!(matches!(read_here(), Ok(None)));
        assert_eq!(
            crate::remove_empty::pending_here(),
            (Pending::none(), AgeBy::Modified)
        );
        assert!(!SYSTEM_LIST.get());
        let outer = SystemList::read();
        assert!(SYSTEM_LIST.get());
        let started = std::thread::spawn(|| (SYSTEM_LIST.get(), matches!(read_here(), Ok(None))));
        assert_eq!(started.join().expect("the thread ends"), (false, true));
        let inner = SystemList::read();
        drop(inner);
        assert!(
            SYSTEM_LIST.get(),
            "the outer guard still reads the system's"
        );
        drop(outer);
        assert!(!SYSTEM_LIST.get());
        assert!(matches!(read_here(), Ok(None)));
    }

    /// Asserts what holds of the list prepared from the reading `read`,
    /// whatever it holds: one that fails, or that holds an entry that cannot
    /// be resolved, names nothing and reckons every age from the newest of a
    /// file's times; one whose every entry resolves (an absent value is an
    /// empty list) reckons them from the modification time, and names
    /// something exactly where it holds an entry.
    #[cfg(windows)]
    fn prepared_as_read(read: &io::Result<Option<Vec<u16>>>) {
        use crate::remove_empty::portable::PortableBackend;
        let (pending, by) = prepare(&PortableBackend, || match read {
            Ok(value) => Ok(value.clone()),
            Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
        });
        let resolved = read
            .as_ref()
            .map(|value| win32_paths(value.as_deref().unwrap_or_default(), devices_here));
        if let Ok(Ok(paths)) = resolved {
            assert_eq!(by, AgeBy::Modified);
            assert_eq!(pending.is_empty(), paths.is_empty());
        } else {
            assert_eq!((pending, by), (Pending::none(), AgeBy::Newest));
        }
    }

    /// The system's own list, read from the registry as every judgement of
    /// a file on disk reads it (Windows alone, while a [`SystemList`]
    /// lives; nothing is written: the values are usually absent, and only an
    /// administrator may write them). It asserts only what holds on any
    /// machine, never what the list holds: the reading gives a value, or
    /// none, or fails; the list prepared from a reading that fails, or that
    /// holds an entry that cannot be resolved, names nothing and reckons
    /// every age from the newest of a file's times; one whose every entry
    /// resolves reckons them from the modification time, and names something
    /// exactly where it holds an entry. What a list holds is tested with the
    /// values that the tests give.
    ///
    /// The same assertions are then made of the readings that a healthy
    /// machine never gives (a reading that fails; an entry on a device that
    /// no machine has), so that every branch of them runs on every Windows
    /// machine, whatever its own list holds (CI's coverage found the branch
    /// of an unreadable list run by no test).
    #[cfg(windows)]
    #[test]
    fn the_systems_list_is_read_from_the_registry() {
        let _system = SystemList::read();
        prepared_as_read(&read_here());
        prepared_as_read(&Err(io::Error::from(io::ErrorKind::PermissionDenied)));
        prepared_as_read(&Ok(Some(multi("\\Device\\Unknown\\b.tmp\0\0"))));
        prepared_as_read(&Ok(None));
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
