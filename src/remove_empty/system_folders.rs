/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The folders of the operating system and of installed software, which a
 * removal and a cleaning refuse as their target, or as a folder their
 * target lies inside, and never enter (decision S2 of the review of 0.4.0).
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

//! The folders of the operating system and of installed software (the
//! owner's decision S2 of 2nd December 2026, recorded in the review of
//! 0.4.0, and the answers to the second review of 3rd December): refusing
//! only the root of the system left `clean-dir -r C:\Windows`, `"C:\Program
//! Files"` and `/usr` accepted, where the default rules would delete the
//! `desktop.ini` files that give system folders their appearance, old `.tmp`
//! files and the contents of programs' `__pycache__` folders.
//!
//! A removal and a cleaning refuse a target that is, or lies inside, one of
//! these folders, and a walk never enters a folder with the identity of one
//! of them:
//!
//! - **Windows:** the folder of Windows, as the system reports it
//!   (`GetSystemWindowsDirectoryW`) and as the variables `SystemRoot` and
//!   `windir` give it; `Program Files`, `Program Files (x86)`, `Program Files
//!   (Arm)` and `ProgramData`, as the variables `ProgramFiles`,
//!   `ProgramFiles(x86)`, `ProgramFiles(Arm)`, `ProgramW6432`, `ProgramData`
//!   and `ALLUSERSPROFILE` give them; and the five by their standard names on
//!   the system's drive: the union of all of them (`windows_folders`).
//! - **macOS:** `/System`, `/Library`, `/usr`, `/bin`, `/sbin`, `/private`,
//!   `/Applications`, `/opt` and `/pkg` (`MACOS`), except the users'
//!   temporary folders inside `/private`: `/private/tmp`, `/private/var/tmp`
//!   and `/private/var/folders` (`MACOS_EXCEPTED`), and so `/tmp`, `/var/tmp`
//!   and `$TMPDIR`, which lead there.
//! - **Linux:** `/usr`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`,
//!   `/libx32`, `/etc`, `/boot`, `/opt`, `/var`, `/proc`, `/sys`, `/dev` and
//!   `/run` (`LINUX`), those that exist, except the folders inside them where
//!   people's files and volumes are: `/run/media`, `/run/user`, `/var/home`,
//!   `/var/mnt` and `/var/tmp` (`LINUX_EXCEPTED`).
//! - Elsewhere none.
//!
//! Home folders, other drives and mounted volumes stay cleanable.
//!
//! A target is compared with them by identity (device and identity on it),
//! which links, firmlinks, bind mounts and `subst` drives do not change, and
//! by canonical path: the target itself, by the identity of the directory
//! that was examined, and then every folder above it, from the path at which
//! its parent was found to lie (the path read back from the parent opened:
//! see `walk::located`), each examined by its path (its identity as well as
//! its path compared): the first of them that is an excepted folder lets the
//! target be, and the first that is one of the folders refuses it, naming
//! that folder ([`folder_words`]). A folder above the target that cannot be
//! examined refuses it ([`UNEXAMINED`]): it fails closed (one that is not
//! there is compared by its path alone). Both are I/O errors, which the
//! programs report with exit status 2, as the refusal of the root of the
//! system. Where the path above a target is not where it lies:
//!
//! - **The data volume of macOS** (`/System/Volumes/Data`) holds the folders
//!   that the system's firmlinks show at the root: a target below it, through
//!   a firmlinked folder (one with the same identity at the root), is judged
//!   by the path it mirrors (`/System/Volumes/Data/Users/x` as `/Users/x`), so
//!   that both paths have one answer ([`mirrored`]).
//! - **A bind mount of Linux** shows a folder of one file system at another
//!   path: where the mount that holds the target shows a folder other than
//!   its file system's root, the path that the folder has on a mount of the
//!   whole file system (`/proc/self/mountinfo`) is judged as well
//!   ([`Protected::aliases`]); where no such mount shows it, a target on the
//!   device of one of the folders is refused ([`unplaced_words`]): it fails closed.
//! - **A share of this computer** (`\\localhost\C$\Windows`, or a share of
//!   any of its folders) shows them at a path that names no folder of the
//!   system: a target reached through a share whose server is this computer
//!   (`localhost`, `127.0.0.1`, `::1`, `.` or the name of the computer), or
//!   through an administrative share of any server (one that Windows itself
//!   makes: a drive's, such as `C$`, or `ADMIN$`, `PRINT$` or `IPC$`), is
//!   refused, and is to be cleaned by its local path, on the computer that
//!   holds it ([`shared`]). A hidden share that people make on another
//!   server (`\\nas\home$`) is a share like any other (the owner's decision
//!   of 3rd December 2026).
//! - What no comparison of paths or of the identities above the target can
//!   see is not seen: a directory hard link of HFS+ (which only Time Machine
//!   makes, on volumes that macOS no longer formats) shows a folder below
//!   another parent, and only the identity of the folder itself is compared.
//!
//! The folders are examined through the platform's own means
//! ([`examine`]: the standard library on Unix, the Windows backend's
//! handles on Windows), never through the backend of the walk, so that what
//! a test stages through its backend does not change them; the identity of
//! the target, and of each folder met in the walk, is the backend's.

#[cfg(any(windows, test))]
use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf};

use super::backend::{Identity, same};
use crate::error::{JetsamError, Result};
use crate::escape::escape_path;

/// The folders of macOS that a target may be neither, nor lie inside: the
/// system, its libraries, its programs and the installed ones (`/opt`,
/// where `MacPorts` lives in `/opt/local`, as `Program Files` on Windows),
/// `/private`, which holds `/etc` and `/var` (but see [`MACOS_EXCEPTED`]),
/// and `/pkg`, a folder of Apple's firmlinked at the root.
#[cfg(any(target_os = "macos", test))]
pub(crate) const MACOS: [&str; 9] = [
    "/System",
    "/Library",
    "/usr",
    "/bin",
    "/sbin",
    "/private",
    "/Applications",
    "/opt",
    "/pkg",
];

/// The users' temporary folders inside `/private`, which stay cleanable,
/// with all that lies inside them (and so `/tmp`, `/var/tmp` and
/// `$TMPDIR`, which lead there).
#[cfg(any(target_os = "macos", test))]
pub(crate) const MACOS_EXCEPTED: [&str; 3] =
    ["/private/tmp", "/private/var/tmp", "/private/var/folders"];

/// The folders of Linux that a target may be neither, nor lie inside: the
/// system, its libraries, its configuration, its boot files, installed
/// software, its variable data and its virtual file systems (those that
/// exist on the system), but see [`LINUX_EXCEPTED`].
#[cfg(any(target_os = "linux", test))]
pub(crate) const LINUX: [&str; 15] = [
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/boot", "/opt",
    "/var", "/proc", "/sys", "/dev", "/run",
];

/// The folders inside those of Linux where people's files and volumes are,
/// which stay cleanable with all that lies inside them: removable volumes
/// (`/run/media/$USER`, where Fedora, Arch and openSUSE mount them), the
/// users' runtime folders (`/run/user`, where GNOME's gvfs shows remote
/// folders), the home folders of the image-based systems (`/var/home`, where
/// Fedora Silverblue and its kin keep them, and `/var/mnt`), and the
/// temporary folder kept across restarts (`/var/tmp`).
#[cfg(any(target_os = "linux", test))]
pub(crate) const LINUX_EXCEPTED: [&str; 5] = [
    "/run/media",
    "/run/user",
    "/var/home",
    "/var/mnt",
    "/var/tmp",
];

/// The variables of the environment of Windows that name a folder of the
/// system or of installed software, in the order in which they are read.
#[cfg(any(windows, test))]
pub(crate) const WINDOWS_VARIABLES: [&str; 8] = [
    "SystemRoot",
    "windir",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramFiles(Arm)",
    "ProgramW6432",
    "ProgramData",
    "ALLUSERSPROFILE",
];

/// The standard names of those folders on the system's drive.
#[cfg(any(windows, test))]
pub(crate) const WINDOWS_STANDARD: [&str; 5] = [
    "Windows",
    "Program Files",
    "Program Files (x86)",
    "Program Files (Arm)",
    "ProgramData",
];

/// The names by which a computer calls itself in the path of a share, in
/// lower case: a share whose server is one of these, or the computer's own
/// name, is a share of this computer (see [`shared`]).
pub(crate) const LOCAL_SERVERS: [&str; 6] = [
    "localhost",
    "127.0.0.1",
    "::1",
    "[::1]",
    "0--1.ipv6-literal.net",
    ".",
];

/// The administrative shares that Windows itself makes on every computer,
/// besides one for each drive (`C$`), in upper case: `ADMIN$` shows the
/// folder of Windows, `PRINT$` the printers' drivers below it, and `IPC$`
/// the channel of its remote calls. A share of another server with one of
/// these names, or a drive's, is refused (see [`administrative`]); any other
/// whose name ends in `$` is only hidden, and is a share like any other.
pub(crate) const ADMINISTRATIVE_SHARES: [&str; 3] = ["ADMIN$", "PRINT$", "IPC$"];

/// Whether `share`, the name of a share, is an administrative share that
/// Windows itself makes: a drive's (one ASCII letter and `$`: `C$`), or one
/// of [`ADMINISTRATIVE_SHARES`], in any ASCII case.
fn administrative(share: &[u8]) -> bool {
    matches!(share, [letter, b'$'] if letter.is_ascii_alphabetic())
        || ADMINISTRATIVE_SHARES
            .iter()
            .any(|name| share.eq_ignore_ascii_case(name.as_bytes()))
}

/// The refusal of a target above which a folder cannot be examined: it
/// cannot be shown to lie outside the folders of the system (it fails
/// closed). The Python package reports the same words.
pub(crate) const UNEXAMINED: &str = "a folder above it cannot be examined, so it cannot be shown to lie outside the folders of the operating system and of installed software";

/// The root of the data volume of macOS, whose firmlinked folders the root
/// of the system shows (see [`mirrored`]).
#[cfg(target_os = "macos")]
pub(crate) const DATA_VOLUME: &str = "/System/Volumes/Data";

/// The words of the refusal of a target that is, or lies inside, the folder
/// `folder` of the operating system or of installed software, or of a
/// folder with its identity met in a walk: the folder named as the programs
/// print a path ([`escape_path`]), so that no name, which on Windows the
/// environment gives, can break or forge a line of the refusal. The Python
/// package reports the same words.
pub(crate) fn folder_words(folder: &Path) -> String {
    format!(
        "it is a folder of the operating system or of installed software ({}), or lies inside one; clean or remove a folder of your own instead",
        escape_path(folder)
    )
}

/// The words of the refusal of a target that a bind mount of Linux shows
/// on the device of the folder `folder`, where no mount of its whole file
/// system tells where it lies (see [`Protected::aliases`]): it cannot be
/// shown to lie outside the folders of the system (it fails closed). The
/// Python package reports the same words.
pub(crate) fn unplaced_words(folder: &Path) -> String {
    format!(
        "it lies, through a mount that shows a folder of its file system, on the file system of a folder of the operating system or of installed software ({}), and where cannot be told, so it cannot be shown to lie outside it",
        escape_path(folder)
    )
}

/// The words of the refusal of a target reached through the share `share`
/// (`\\server\share`) of this computer, or through an administrative share
/// (see [`shared`]). The Python package reports the same words.
pub(crate) fn shared_words(share: &str) -> String {
    format!(
        "it is reached through a share of this computer, or an administrative share ({}); clean or remove it by its local path, on the computer that holds it, instead",
        escape_path(Path::new(share))
    )
}

/// The folders of Windows, from the folder of Windows that the system
/// reports (`windows`, where it could be had) and the variables of the
/// environment (`variable`): that folder; the folder that each of
/// [`WINDOWS_VARIABLES`] names; and [`WINDOWS_STANDARD`] on the system's
/// drive, the drive of the folder of Windows, else of `SystemRoot`, else of
/// `windir`, else `SystemDrive`, else `C:`, so that the standard folders are
/// refused wherever nothing says where the system lies (it fails closed).
/// Each once, by its key; an empty value names nothing. Pure, so that it is
/// tested on every platform.
#[cfg(any(windows, test))]
pub(crate) fn windows_folders(
    windows: Option<OsString>,
    variable: impl Fn(&str) -> Option<OsString>,
) -> Vec<PathBuf> {
    let drive = [
        windows.clone(),
        variable("SystemRoot"),
        variable("windir"),
        variable("SystemDrive"),
    ]
    .into_iter()
    .flatten()
    .find_map(|value| drive_of(value.as_encoded_bytes()))
    .unwrap_or_else(|| "C:".to_owned());
    let mut given: Vec<OsString> = windows.into_iter().collect();
    given.extend(WINDOWS_VARIABLES.iter().filter_map(|name| variable(name)));
    given.retain(|value| !value.is_empty());
    let mut folders: Vec<PathBuf> = Vec::new();
    let standard = WINDOWS_STANDARD
        .iter()
        .map(|name| OsString::from(format!("{drive}\\{name}")));
    for value in given.into_iter().chain(standard) {
        let key = key_of(value.as_encoded_bytes(), true);
        if !folders
            .iter()
            .any(|folder| key_of(folder.as_os_str().as_encoded_bytes(), true) == key)
        {
            folders.push(PathBuf::from(value));
        }
    }
    folders
}

/// The drive (`C:`, its letter as given) of a path of Windows whose encoded
/// bytes are `path`, written plainly or verbatim (`\\?\C:\`, `\??\C:\`);
/// `None` for any other.
#[cfg(any(windows, test))]
fn drive_of(path: &[u8]) -> Option<String> {
    let path = path
        .strip_prefix(br"\\?\")
        .or_else(|| path.strip_prefix(br"\??\"))
        .unwrap_or(path);
    match path {
        [letter, b':', ..] if letter.is_ascii_alphabetic() => {
            Some(format!("{}:", char::from(*letter)))
        }
        _ => None,
    }
}

/// The share (`\\server\share`, as written) through which the path whose
/// encoded bytes are `path` reaches its folder, if it is a share of this
/// computer, whose server is one of [`LOCAL_SERVERS`] or `computer` (the
/// computer's own name), in any ASCII case, or an administrative share that
/// Windows makes (a drive's, `C$`, or one of [`ADMINISTRATIVE_SHARES`]: see
/// [`administrative`]), on any server: `None` for any other path, a hidden
/// share of another server (`\\nas\home$`) included. A share is read written plainly (`\\server\share`, either
/// separator) or verbatim (`\\?\UNC\server\share`). Pure, so that it is
/// tested on every platform; only Windows reads paths so.
pub(crate) fn shared(path: &[u8], computer: Option<&str>) -> Option<String> {
    let separator = |byte: &u8| matches!(byte, b'\\' | b'/');
    let rest = if path.len() >= 8 && path[..8].eq_ignore_ascii_case(br"\\?\unc\") {
        &path[8..]
    } else {
        match path {
            [first, second, rest @ ..]
                if separator(first) && separator(second) && !rest.starts_with(b"?") =>
            {
                rest
            }
            _ => return None,
        }
    };
    let mut parts = rest.split(separator).filter(|part| !part.is_empty());
    let server = parts.next()?;
    let share = parts.next()?;
    let local = LOCAL_SERVERS
        .iter()
        .any(|name| server.eq_ignore_ascii_case(name.as_bytes()))
        || computer
            .is_some_and(|name| !name.is_empty() && server.eq_ignore_ascii_case(name.as_bytes()));
    (local || administrative(share)).then(|| {
        format!(
            r"\\{}\{}",
            String::from_utf8_lossy(server),
            String::from_utf8_lossy(share)
        )
    })
}

/// The key by which a path whose encoded bytes are `path` is compared with
/// the folders: on Windows (`windows`) without its verbatim prefix
/// (`\\?\`, `\??\`, and `\\?\UNC\` for `\\`), with `\` for `/`, ASCII
/// letters in lower case and no separator at its end; elsewhere its bytes,
/// with no `/` at its end but for the root. Both forms are built on every
/// platform, so that the decision is tested everywhere.
pub(crate) fn key_of(path: &[u8], windows: bool) -> Vec<u8> {
    if !windows {
        let mut key = path.to_vec();
        while key.len() > 1 && key.last() == Some(&b'/') {
            key.pop();
        }
        return key;
    }
    let mut key: Vec<u8> = path
        .iter()
        .map(|&byte| {
            if byte == b'/' {
                b'\\'
            } else {
                byte.to_ascii_lowercase()
            }
        })
        .collect();
    if let Some(share) = key.strip_prefix(br"\\?\unc\") {
        key = [br"\\".as_slice(), share].concat();
    } else if let Some(rest) = key
        .strip_prefix(br"\\?\")
        .or_else(|| key.strip_prefix(br"\??\"))
    {
        key = rest.to_vec();
    }
    while key.last() == Some(&b'\\') {
        key.pop();
    }
    key
}

/// The path that `target` mirrors where it lies on the data volume of macOS
/// (`mirror.volume`, `/System/Volumes/Data`) through a firmlinked folder:
/// the first folder below the data volume's root that the system shows at
/// its own name in `mirror.shown` (`/`), with the same identity, both known
/// (`examine` examines them). `/System/Volumes/Data/Users/x` is then
/// `/Users/x`, the same folder under the path by which the system shows it.
/// `None` for any other path, the data volume's root included (a root of the
/// system: see the cleaning's `system_volumes`). Pure but for `examine`, so
/// that it is tested on every platform.
pub(crate) fn mirrored(
    target: &Path,
    mirror: &Mirror,
    examine: impl Fn(&Path) -> io::Result<Identity>,
) -> Option<PathBuf> {
    let rest = target.strip_prefix(&mirror.volume).ok()?;
    let Some(Component::Normal(first)) = rest.components().next() else {
        return None;
    };
    let on_volume = examine(&mirror.volume.join(first)).ok()?;
    let shown = examine(&mirror.shown.join(first)).ok()?;
    (on_volume.known() && shown.known() && !on_volume.differs(shown))
        .then(|| mirror.shown.join(rest))
}

/// The data volume of macOS and the folder at which the system shows its
/// firmlinked folders (see [`mirrored`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mirror {
    /// The root of the data volume (`/System/Volumes/Data`).
    pub(crate) volume: PathBuf,
    /// Where the system shows its firmlinked folders (`/`).
    pub(crate) shown: PathBuf,
}

/// Whether a target reached through a share of this computer, or through an
/// administrative share, is refused (see [`shared`]), and by which name the
/// computer is called besides [`LOCAL_SERVERS`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Shares {
    /// Whether such a target is refused: on Windows, whose paths name
    /// shares.
    pub(crate) refused: bool,
    /// The computer's own name (`COMPUTERNAME`), where it is known.
    pub(crate) computer: Option<String>,
}

/// A mount of Linux, as `/proc/self/mountinfo` gives it: what the
/// comparison of a target with the folders of the system needs of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mount {
    /// The device of its file system (`major:minor`, as `st_dev` encodes
    /// them).
    pub(crate) device: u64,
    /// The folder of its file system that it shows (`/` for the whole file
    /// system).
    pub(crate) root: PathBuf,
    /// Where it shows it.
    pub(crate) point: PathBuf,
}

/// The mounts of `/proc/self/mountinfo`, whose text is `text`, in its order:
/// each line's device (field 3, `major:minor`), root (field 4) and mount
/// point (field 5), their octal escapes (`\040` for a space) read back; a
/// line that cannot be read is left out. Pure, so that it is tested on every
/// platform.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn mounts_of(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let device = fields.nth(2)?;
            let root = fields.next()?;
            let point = fields.next()?;
            let (major, minor) = device.split_once(':')?;
            let (major, minor) = (major.parse::<u64>().ok()?, minor.parse::<u64>().ok()?);
            Some(Mount {
                device: device_number(major, minor),
                root: PathBuf::from(unescaped(root)),
                point: PathBuf::from(unescaped(point)),
            })
        })
        .collect()
}

/// The device number of `major` and `minor` as Linux encodes `st_dev`
/// (`makedev` of glibc and of the kernel's `new_encode_dev`).
#[cfg(any(target_os = "linux", test))]
const fn device_number(major: u64, minor: u64) -> u64 {
    ((major & 0xffff_f000) << 32)
        | ((major & 0x0fff) << 8)
        | ((minor & 0xffff_ff00) << 12)
        | (minor & 0xff)
}

/// A field of `/proc/self/mountinfo` with its octal escapes (`\NNN`, which
/// the kernel writes for a space, a tab, a line feed and a backslash) read
/// back.
#[cfg(any(target_os = "linux", test))]
fn unescaped(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let octal = bytes
            .get(index + 1..index + 4)
            .filter(|digits| {
                bytes[index] == b'\\' && digits.iter().all(|digit| (b'0'..=b'7').contains(digit))
            })
            .map(|digits| {
                digits
                    .iter()
                    .fold(0_u32, |value, digit| value * 8 + u32::from(digit - b'0'))
            });
        if let Some(byte) = octal.and_then(|value| u8::try_from(value).ok()) {
            out.push(byte);
            index += 4;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether `ancestor` is `path` or a folder above it, name by name.
fn holds(ancestor: &Path, path: &Path) -> bool {
    path.starts_with(ancestor)
}

/// A folder of the system, or an excepted one, as a target is compared with
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Guarded {
    /// The folder as listed, which a refusal names.
    pub(crate) shown: PathBuf,
    /// The key of its canonical path (of its path as listed, where it cannot
    /// be made canonical): see [`key_of`].
    pub(crate) key: Vec<u8>,
    /// Its identity, unknown where it cannot be examined.
    pub(crate) identity: Identity,
}

impl Guarded {
    /// Whether the folder whose key is `key` and whose identity is
    /// `identity` is this one: the same identity, both known, or the same
    /// key.
    fn is(&self, key: &[u8], identity: Identity) -> bool {
        (same(identity.device, self.identity.device) && same(identity.inode, self.identity.inode))
            || self.key == key
    }
}

/// The folders of the system and the excepted folders inside them, as a
/// removal and a cleaning compare targets and folders with them, with what
/// shows a folder at another path on this platform.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Protected {
    /// The folders of the operating system and of installed software.
    pub(crate) folders: Vec<Guarded>,
    /// The folders inside them that stay cleanable.
    pub(crate) excepted: Vec<Guarded>,
    /// On macOS, the data volume, whose firmlinked folders the root shows
    /// (see [`mirrored`]); `None` elsewhere.
    pub(crate) mirror: Option<Mirror>,
    /// On Linux, the mounts of this process, in the order of
    /// `/proc/self/mountinfo` (see [`Protected::aliases`]); none elsewhere,
    /// or where the table cannot be read.
    pub(crate) mounts: Vec<Mount>,
    /// On Windows, whether a target reached through a share of this
    /// computer, or an administrative share, is refused (see [`shared`]).
    pub(crate) shares: Shares,
}

/// An identity of which nothing is known: that of a folder that cannot be
/// examined, and of every folder on a platform whose standard library gives
/// none.
const UNKNOWN: Identity = Identity {
    device: None,
    inode: None,
};

/// The places of a target to compare with the folders (see
/// [`Protected::aliases`]), or the folder on whose device a target lies
/// where no place can be told.
type Aliases<'p> = std::result::Result<Vec<PathBuf>, &'p Guarded>;

impl Protected {
    /// The folders of this platform (see the module docs), as they are
    /// found on it now, with what shows a folder at another path here.
    pub(crate) fn here() -> Self {
        let (folders, excepted) = listed();
        Self {
            mirror: data_volume(),
            mounts: mounts_here(),
            shares: shares_here(),
            ..Self::seen(&folders, &excepted, examine)
        }
    }

    /// The folders `folders` and the excepted folders `excepted`, each that
    /// exists, examined through `examine` (its identity) and made canonical
    /// (its key): one that is not there is left out; one that cannot be
    /// examined is kept with its key alone. Nothing shows a folder at
    /// another path.
    pub(crate) fn seen(
        folders: &[PathBuf],
        excepted: &[PathBuf],
        examine: impl Fn(&Path) -> io::Result<Identity>,
    ) -> Self {
        let guard = |paths: &[PathBuf]| -> Vec<Guarded> {
            paths
                .iter()
                .filter_map(|path| {
                    let identity = match examine(path) {
                        Ok(identity) => identity,
                        Err(cause) if cause.kind() == io::ErrorKind::NotFound => return None,
                        Err(_) => UNKNOWN,
                    };
                    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
                    Some(Guarded {
                        shown: path.clone(),
                        key: key_of(canonical.as_os_str().as_encoded_bytes(), cfg!(windows)),
                        identity,
                    })
                })
                .collect()
        };
        Self {
            folders: guard(folders),
            excepted: guard(excepted),
            ..Self::default()
        }
    }

    /// The folder of the system with the identity `identity`, both known,
    /// if there is one: what a walk never enters.
    pub(crate) fn holding(&self, identity: Identity) -> Option<&Guarded> {
        self.folders.iter().find(|folder| {
            same(identity.device, folder.identity.device)
                && same(identity.inode, folder.identity.inode)
        })
    }

    /// The other paths at which a bind mount shows the folder at `target`
    /// (see the module docs): where the mount that holds it (the one whose
    /// mount point is the longest that holds it, the last of the table among
    /// equals) shows a folder other than its file system's root, the path
    /// that its folder has on another mount of the same file system that
    /// shows a folder above it (the nearest: the root of the file system
    /// itself where nothing nearer is mounted). `Err` with the folder of the
    /// system on whose device the target lies, where no such mount shows it
    /// and the device is one of the folders'; no paths otherwise.
    pub(crate) fn aliases(&self, target: &Path) -> Aliases<'_> {
        // max_by_key gives the last of the longest, as the table orders them.
        let Some(mount) = self
            .mounts
            .iter()
            .filter(|mount| holds(&mount.point, target))
            .max_by_key(|mount| mount.point.components().count())
        else {
            return Ok(Vec::new());
        };
        if mount.root == Path::new("/") {
            return Ok(Vec::new());
        }
        let below = target.strip_prefix(&mount.point).unwrap_or(Path::new(""));
        let whole = self
            .mounts
            .iter()
            .filter(|other| {
                !std::ptr::eq(*other, mount)
                    && other.device == mount.device
                    && holds(&other.root, &mount.root)
            })
            .max_by_key(|other| other.root.components().count());
        if let Some(whole) = whole {
            let within = mount
                .root
                .strip_prefix(&whole.root)
                .unwrap_or(Path::new(""));
            return Ok(vec![whole.point.join(within).join(below)]);
        }
        match self
            .folders
            .iter()
            .find(|folder| folder.identity.device == Some(mount.device))
        {
            Some(folder) => Err(folder),
            None => Ok(Vec::new()),
        }
    }

    /// Refuses the target shown as `path` and found at `place` (its parent's
    /// path joined with its name, or, for a root, the root), of the identity
    /// `identity`, if it is reached through a share of this computer or an
    /// administrative share (by the path given or by `place`: see
    /// [`shared`]), or if it is, or lies inside, one of the folders (see the
    /// module docs): at `place`, or, on the data volume of macOS, at the path
    /// it mirrors instead (see [`mirrored`]), and at every path at which a
    /// bind mount of Linux shows it (see [`Protected::aliases`]). Every folder
    /// above it is examined through `examine`, one that cannot be examined
    /// refusing it (one that is not there, as a path read back from a folder
    /// that has since been moved may name, is compared by its path alone: no
    /// folder of the system is missing). Nothing is examined when there are
    /// no folders.
    ///
    /// # Errors
    ///
    /// [`JetsamError::Io`], with [`shared_words`] of the share, the
    /// [`folder_words`] of the folder found, [`UNEXAMINED`], or the
    /// [`unplaced_words`] of the folder on whose device a mount shows it.
    pub(crate) fn refuse(
        &self,
        path: &Path,
        place: &Path,
        identity: Identity,
        examine: impl Fn(&Path) -> io::Result<Identity>,
    ) -> Result<()> {
        let refused = |words: String| JetsamError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidInput, words),
        };
        if self.shares.refused {
            for given in [path, place] {
                let computer = self.shares.computer.as_deref();
                if let Some(share) = shared(given.as_os_str().as_encoded_bytes(), computer) {
                    return Err(refused(shared_words(&share)));
                }
            }
        }
        if self.folders.is_empty() {
            return Ok(());
        }
        let first = self
            .mirror
            .as_ref()
            .and_then(|mirror| mirrored(place, mirror, &examine))
            .unwrap_or_else(|| place.to_path_buf());
        let mut places = vec![first];
        match self.aliases(place) {
            Ok(aliases) => places.extend(aliases),
            Err(folder) => return Err(refused(unplaced_words(&folder.shown))),
        }
        // Each is a path to the same folder, of the same identity.
        for place in places {
            self.refuse_place(&place, identity, &examine)
                .map_err(refused)?;
        }
        Ok(())
    }

    /// Refuses the target at `place`, of the identity `identity`, if it is,
    /// or lies inside, one of the folders: the target itself, and then every
    /// folder above it, examined through `examine` (see [`Self::refuse`]).
    /// `Err` with the words of the refusal.
    fn refuse_place(
        &self,
        place: &Path,
        identity: Identity,
        examine: impl Fn(&Path) -> io::Result<Identity>,
    ) -> std::result::Result<(), String> {
        let mut chain = vec![(place.to_path_buf(), identity)];
        for folder in place.ancestors().skip(1) {
            // One that is not there has no identity, and is compared by its
            // path alone: no folder of the system is missing.
            let found = match examine(folder) {
                Ok(found) => found,
                Err(cause) if cause.kind() == io::ErrorKind::NotFound => UNKNOWN,
                Err(_) => return Err(UNEXAMINED.to_owned()),
            };
            chain.push((folder.to_path_buf(), found));
        }
        for (folder, identity) in chain {
            let key = key_of(folder.as_os_str().as_encoded_bytes(), cfg!(windows));
            if self
                .excepted
                .iter()
                .any(|excepted| excepted.is(&key, identity))
            {
                return Ok(());
            }
            if let Some(found) = self
                .folders
                .iter()
                .find(|guarded| guarded.is(&key, identity))
            {
                return Err(folder_words(&found.shown));
            }
        }
        Ok(())
    }
}

/// The identity of the folder at `path`, following links, as the backend of
/// this platform would read it: the device and inode of the standard library
/// on Unix.
#[cfg(unix)]
pub(crate) fn examine(path: &Path) -> io::Result<Identity> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata(path)?;
    Ok(Identity {
        device: Some(metadata.dev()),
        inode: Some(u128::from(metadata.ino())),
    })
}

/// The identity of the folder at `path`, following links, as the backend of
/// this platform reads it: through the Windows backend's handles (the volume
/// serial number and file identifier of `FileIdInfo`), which the standard
/// library does not give.
#[cfg(windows)]
pub(crate) fn examine(path: &Path) -> io::Result<Identity> {
    use super::backend::Backend as _;
    super::windows::WindowsBackend
        .stat_path(path)
        .map(|meta| meta.identity())
}

/// The identity of the folder at `path` elsewhere: none known, but the
/// folder must be there.
#[cfg(not(any(unix, windows)))]
pub(crate) fn examine(path: &Path) -> io::Result<Identity> {
    std::fs::metadata(path).map(|_| UNKNOWN)
}

/// The folders of this platform, and the excepted folders inside them: on
/// macOS [`MACOS`] and [`MACOS_EXCEPTED`].
#[cfg(target_os = "macos")]
fn listed() -> (Vec<PathBuf>, Vec<PathBuf>) {
    (
        MACOS.iter().map(PathBuf::from).collect(),
        MACOS_EXCEPTED.iter().map(PathBuf::from).collect(),
    )
}

/// The folders of this platform: on Linux [`LINUX`], and [`LINUX_EXCEPTED`]
/// excepted.
#[cfg(target_os = "linux")]
fn listed() -> (Vec<PathBuf>, Vec<PathBuf>) {
    (
        LINUX.iter().map(PathBuf::from).collect(),
        LINUX_EXCEPTED.iter().map(PathBuf::from).collect(),
    )
}

/// The folders of this platform: on Windows [`windows_folders`], from the
/// folder of Windows that the system reports and the environment, none
/// excepted.
#[cfg(windows)]
fn listed() -> (Vec<PathBuf>, Vec<PathBuf>) {
    (
        // A closure, which takes a name of any lifetime, as var_os does not.
        windows_folders(super::windows::windows_folder(), |name| {
            std::env::var_os(name)
        }),
        Vec::new(),
    )
}

/// The folders of this platform: none, on a platform that the owner's
/// decision does not name.
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn listed() -> (Vec<PathBuf>, Vec<PathBuf>) {
    (Vec::new(), Vec::new())
}

/// The data volume of this platform and the folder at which the system
/// shows its firmlinked folders: on macOS [`DATA_VOLUME`] and `/`.
#[cfg(target_os = "macos")]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is that of the other platforms, which have none"
)]
fn data_volume() -> Option<Mirror> {
    Some(Mirror {
        volume: PathBuf::from(DATA_VOLUME),
        shown: PathBuf::from("/"),
    })
}

/// The data volume of this platform: none but on macOS.
#[cfg(not(target_os = "macos"))]
fn data_volume() -> Option<Mirror> {
    None
}

/// The mounts of this process, from `/proc/self/mountinfo` (none where it
/// cannot be read).
#[cfg(target_os = "linux")]
fn mounts_here() -> Vec<Mount> {
    std::fs::read_to_string("/proc/self/mountinfo")
        .map(|text| mounts_of(&text))
        .unwrap_or_default()
}

/// The mounts of this process: none known but on Linux.
#[cfg(not(target_os = "linux"))]
fn mounts_here() -> Vec<Mount> {
    Vec::new()
}

/// Whether a target reached through a share of this computer, or an
/// administrative share, is refused here (on Windows), with the computer's
/// own name (the variable `COMPUTERNAME`).
#[cfg(windows)]
fn shares_here() -> Shares {
    Shares {
        refused: true,
        computer: std::env::var("COMPUTERNAME").ok(),
    }
}

/// Whether a target reached through a share is refused here: not but on
/// Windows, where paths name shares.
#[cfg(not(windows))]
fn shares_here() -> Shares {
    Shares::default()
}
