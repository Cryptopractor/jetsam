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
//! 0.4.0): refusing only the root of the system left `clean-dir -r
//! C:\Windows`, `"C:\Program Files"` and `/usr` accepted, where the default
//! rules would delete the `desktop.ini` files that give system folders their
//! appearance, old `.tmp` files and the contents of programs'
//! `__pycache__` folders.
//!
//! A removal and a cleaning refuse a target that is, or lies inside, one of
//! these folders, and a walk never enters a folder with the identity of one
//! of them:
//!
//! - **Windows:** the folder of Windows, as the system reports it
//!   (`GetSystemWindowsDirectoryW`) and as the variables `SystemRoot` and
//!   `windir` give it; `Program Files`, `Program Files (x86)` and
//!   `ProgramData`, as the variables `ProgramFiles`, `ProgramFiles(x86)`,
//!   `ProgramW6432`, `ProgramData` and `ALLUSERSPROFILE` give them; and the
//!   four by their standard names on the system's drive: the union of all of
//!   them (`windows_folders`).
//! - **macOS:** `/System`, `/Library`, `/usr`, `/bin`, `/sbin`, `/private`,
//!   `/Applications` and `/opt` (`MACOS`), except the users' temporary
//!   folders inside `/private`: `/private/tmp`, `/private/var/tmp` and
//!   `/private/var/folders` (`MACOS_EXCEPTED`), and so `/tmp`, `/var/tmp` and
//!   `$TMPDIR`, which lead there.
//! - **Linux:** `/usr`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`,
//!   `/libx32`, `/etc`, `/boot`, `/opt`, `/var`, `/proc`, `/sys`, `/dev` and
//!   `/run` (`LINUX`), those that exist.
//! - Elsewhere none.
//!
//! Home folders, other drives and mounted volumes stay cleanable.
//!
//! A target is compared with them by identity (device and identity on it),
//! which links, firmlinks, bind mounts and `subst` drives do not change, and
//! by canonical path. The target itself, by the identity of the directory
//! that was examined, and then every folder above it, from the path at which
//! its parent was found to lie (the path read back from the parent opened:
//! see `walk::located`), each examined by its path: the first of them that
//! is an excepted folder lets the target be, and the first that is one of
//! the folders refuses it, naming that folder ([`folder_words`]). A folder
//! above the target that cannot be examined refuses it ([`UNEXAMINED`]): it
//! fails closed (one that is not there is compared by its path alone). Both are I/O errors, which the programs report with exit
//! status 2, as the refusal of the root of the system.
//!
//! The folders are examined through the platform's own means
//! ([`examine`]: the standard library on Unix, the Windows backend's
//! handles on Windows), never through the backend of the walk, so that what
//! a test stages through its backend does not change them; the identity of
//! the target, and of each folder met in the walk, is the backend's.

#[cfg(any(windows, test))]
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use super::backend::{Identity, same};
use crate::error::{JetsamError, Result};

/// The folders of macOS that a target may be neither, nor lie inside: the
/// system, its libraries, its programs and the installed ones (`/opt`,
/// where `MacPorts` lives in `/opt/local`, as `Program Files` on Windows),
/// and `/private`, which holds `/etc` and `/var` (but see
/// [`MACOS_EXCEPTED`]).
#[cfg(any(target_os = "macos", test))]
pub(crate) const MACOS: [&str; 8] = [
    "/System",
    "/Library",
    "/usr",
    "/bin",
    "/sbin",
    "/private",
    "/Applications",
    "/opt",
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
/// exist on the system).
#[cfg(any(target_os = "linux", test))]
pub(crate) const LINUX: [&str; 15] = [
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/boot", "/opt",
    "/var", "/proc", "/sys", "/dev", "/run",
];

/// The variables of the environment of Windows that name a folder of the
/// system or of installed software, in the order in which they are read.
#[cfg(any(windows, test))]
pub(crate) const WINDOWS_VARIABLES: [&str; 7] = [
    "SystemRoot",
    "windir",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "ProgramData",
    "ALLUSERSPROFILE",
];

/// The standard names of those folders on the system's drive.
#[cfg(any(windows, test))]
pub(crate) const WINDOWS_STANDARD: [&str; 4] = [
    "Windows",
    "Program Files",
    "Program Files (x86)",
    "ProgramData",
];

/// The refusal of a target above which a folder cannot be examined: it
/// cannot be shown to lie outside the folders of the system (it fails
/// closed). The Python package reports the same words.
pub(crate) const UNEXAMINED: &str = "a folder above it cannot be examined, so it cannot be shown to lie outside the folders of the operating system and of installed software";

/// The words of the refusal of a target that is, or lies inside, the folder
/// `folder` of the operating system or of installed software, or of a
/// folder with its identity met in a walk. The Python package reports the
/// same words.
pub(crate) fn folder_words(folder: &Path) -> String {
    format!(
        "it is a folder of the operating system or of installed software ({}), or lies inside one; clean or remove a folder of your own instead",
        folder.display()
    )
}

/// The folders of Windows, from the folder of Windows that the system
/// reports (`windows`, where it could be had) and the variables of the
/// environment (`variable`): that folder; the folder that each of
/// [`WINDOWS_VARIABLES`] names; and [`WINDOWS_STANDARD`] on the system's
/// drive, the drive of the folder of Windows (else of `SystemRoot` or
/// `windir`, else `SystemDrive`, else `C:`, so that the standard folders
/// are refused wherever nothing says where the system lies: it fails
/// closed). Each once, by its key; an empty value names nothing. Pure, so
/// that it is tested on every platform.
#[cfg(any(windows, test))]
pub(crate) fn windows_folders(
    windows: Option<OsString>,
    variable: impl Fn(&str) -> Option<OsString>,
) -> Vec<PathBuf> {
    let mut given: Vec<OsString> = windows.into_iter().collect();
    given.extend(WINDOWS_VARIABLES.iter().filter_map(|name| variable(name)));
    given.retain(|value| !value.is_empty());
    let drive = given
        .iter()
        .take(3)
        .find_map(|value| drive_of(value.as_encoded_bytes()))
        .or_else(|| {
            variable("SystemDrive")
                .as_deref()
                .and_then(|value| drive_of(value.as_encoded_bytes()))
        })
        .unwrap_or_else(|| "C:".to_owned());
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
/// removal and a cleaning compare targets and folders with them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Protected {
    /// The folders of the operating system and of installed software.
    pub(crate) folders: Vec<Guarded>,
    /// The folders inside them that stay cleanable.
    pub(crate) excepted: Vec<Guarded>,
}

/// An identity of which nothing is known: that of a folder that cannot be
/// examined, and of every folder on a platform whose standard library gives
/// none.
const UNKNOWN: Identity = Identity {
    device: None,
    inode: None,
};

impl Protected {
    /// The folders of this platform (see the module docs), as they are
    /// found on it now.
    pub(crate) fn here() -> Self {
        let (folders, excepted) = listed();
        Self::seen(&folders, &excepted, examine)
    }

    /// The folders `folders` and the excepted folders `excepted`, each that
    /// exists, examined through `examine` (its identity) and made canonical
    /// (its key): one that is not there is left out; one that cannot be
    /// examined is kept with its key alone.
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

    /// Refuses the target shown as `path`, named `name` in its parent, of the
    /// identity `identity`, whose parent lies at `location`, if it is or
    /// lies inside one of the folders (see the module docs); every folder
    /// above it examined through `examine`, one that cannot be examined
    /// refusing it (one that is not there, as a path read back from a
    /// folder that has since been moved may name, is compared by its path
    /// alone: no folder of the system is missing). Nothing is examined when
    /// there are no folders.
    ///
    /// # Errors
    ///
    /// [`JetsamError::Io`], with [`folder_words`] of the folder found, or
    /// [`UNEXAMINED`].
    pub(crate) fn refuse(
        &self,
        path: &Path,
        location: &Path,
        name: &std::ffi::OsStr,
        identity: Identity,
        examine: impl Fn(&Path) -> io::Result<Identity>,
    ) -> Result<()> {
        if self.folders.is_empty() {
            return Ok(());
        }
        let refused = |words: String| JetsamError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidInput, words),
        };
        let target = location.join(name);
        let mut chain = vec![(target.clone(), identity)];
        for folder in location.ancestors() {
            // One that is not there has no identity, and is compared by its
            // path alone: no folder of the system is missing.
            let found = match examine(folder) {
                Ok(found) => found,
                Err(cause) if cause.kind() == io::ErrorKind::NotFound => UNKNOWN,
                Err(_) => return Err(refused(UNEXAMINED.to_owned())),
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
                return Err(refused(folder_words(&found.shown)));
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

/// The folders of this platform: on Linux [`LINUX`], none excepted.
#[cfg(target_os = "linux")]
fn listed() -> (Vec<PathBuf>, Vec<PathBuf>) {
    (LINUX.iter().map(PathBuf::from).collect(), Vec::new())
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
