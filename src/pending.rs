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
//! renamed or deleted when Windows next starts, in the registry value
//! `PendingFileRenameOperations` of
//! `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`: a multi-string
//! of pairs, a source and a destination, each an NT path (`\??\C:\dir\file`),
//! the destination empty for a deletion, a leading `!` marking a rename
//! that replaces an existing file. The installer system NSIS stages an
//! in-use library so, as a `.tmp` file renamed into place at the restart,
//! and Windows Update does the same: a file named there, as source or
//! destination, is kept whatever its age or its name.
//!
//! Every judgement of a file on disk consults the list for every verdict
//! it gives, before the name is judged (the decision as amended the same
//! day): `classify` answers `NameVerdict::PendingReboot` for a listed
//! file, a removal refuses it with `NonJunkReason::PendingReboot`, and a
//! cleaning keeps it, with its companion and the describer of its folder.
//! A file whose identity is not wholly known and whose final path cannot
//! be had cannot be told from a listed one, and is taken to be listed
//! ([`Pending::holds`]: it fails closed).
//!
//! The list is read once on each public call (it changes over time), only
//! on Windows; elsewhere it is empty and nothing is read. A list that is
//! absent is empty; one that cannot be read makes every judgement of age
//! of that call fall back to the newest of the file's modification, change
//! and creation times ([`AgeBy::Newest`]), which a staged library's fresh
//! change and creation times keep young (it fails closed). The parsing of
//! the multi-string and the comparison of paths are pure, here, and tested
//! on every platform.

use std::path::{Path, PathBuf};

use crate::is_junk::AgeBy;
use crate::remove_empty::backend::{Backend, Identity};

/// An identity of which nothing is known: compared by its path alone.
pub(crate) const UNKNOWN: Identity = Identity {
    device: None,
    inode: None,
};

/// The files on the list of reboot operations, as a judgement compares a
/// file with them: the key of each path as listed, and of its final path
/// where it can be resolved (see [`path_key`]), and the identity of each
/// that could be examined (both catch 8.3 short names, links and other
/// spellings of the same file).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Pending {
    /// The keys of the paths listed.
    keys: Vec<String>,
    /// The identities of the files listed that could be examined.
    identities: Vec<Identity>,
}

impl Pending {
    /// No file listed: the list of a platform other than Windows, or one
    /// absent.
    pub(crate) const fn none() -> Self {
        Self {
            keys: Vec::new(),
            identities: Vec::new(),
        }
    }

    /// The list of the paths `paths` (as [`pending_paths`] gives them), each
    /// examined through `identity` (`None` if it cannot be), and none
    /// resolved: the tests' way of naming files by their identity or their
    /// path alone.
    #[cfg(test)]
    pub(crate) fn of(paths: &[Vec<u16>], identity: impl FnMut(&Path) -> Option<Identity>) -> Self {
        Self::resolved(paths, identity, |_| None)
    }

    /// The list of the paths `paths` (as [`pending_paths`] gives them), each
    /// examined through `identity` (`None` if it cannot be), and each also
    /// resolved through `canonical` to its final path (`None` if it cannot
    /// be), whose key is kept beside the key of the path as listed: a list
    /// that names a file by an 8.3 short name, or through a link, then
    /// names its final path too, which a backend that knows no identities
    /// (the path-based backend on Windows) compares a file's final path
    /// with.
    pub(crate) fn resolved(
        paths: &[Vec<u16>],
        mut identity: impl FnMut(&Path) -> Option<Identity>,
        mut canonical: impl FnMut(&Path) -> Option<PathBuf>,
    ) -> Self {
        let mut pending = Self::none();
        for path in paths {
            let openable = openable(path);
            if let Some(found) = identity(&openable) {
                pending.identities.push(found);
            }
            if let Some(resolved) = canonical(&openable) {
                let units: Vec<u16> = resolved.to_string_lossy().encode_utf16().collect();
                pending.keys.push(path_key(&units));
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
    /// final path, compared as Windows compares paths. Where neither can be
    /// had, the identity unknown and the final path too, it cannot be told
    /// whether the file is listed, and it is taken to be: kept (it fails
    /// closed).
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
                let units: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
                self.keys.contains(&path_key(&units))
            }
            None => !known,
        }
    }
}

/// The paths of a `PendingFileRenameOperations` multi-string (`multi`, its
/// UTF-16 units): every string that is not empty (the empty destinations
/// of deletions, and the terminators, are not paths), a leading `!` (a
/// rename that replaces an existing file) removed.
pub(crate) fn pending_paths(multi: &[u16]) -> Vec<Vec<u16>> {
    multi
        .split(|&unit| unit == 0)
        .filter(|path| !path.is_empty())
        .map(|path| {
            path.strip_prefix(&[u16::from(b'!')])
                .unwrap_or(path)
                .to_vec()
        })
        .filter(|path| !path.is_empty())
        .collect()
}

/// The key that a path is compared by, as Windows compares paths: its
/// separators made `\`, the prefix of the NT namespace (`\??\`) or the
/// verbatim one (`\\?\`) removed, `UNC\` after it made the `\\` of a share,
/// a trailing `\` removed, and every character in upper case (paths are
/// compared without regard to case). Characters that are not valid UTF-16
/// are replaced (U+FFFD) and so compared as one another.
pub(crate) fn path_key(path: &[u16]) -> String {
    let text: String = String::from_utf16_lossy(path).replace('/', "\\");
    let rest = text
        .strip_prefix(r"\??\")
        .or_else(|| text.strip_prefix(r"\\?\"));
    let plain = match rest {
        Some(rest) => match rest.get(..4) {
            Some(unc) if unc.eq_ignore_ascii_case(r"UNC\") => format!(r"\\{}", &rest[4..]),
            _ => rest.to_owned(),
        },
        None => text,
    };
    plain.trim_end_matches('\\').to_uppercase()
}

/// The path to examine a listed file by: as written, but for the prefix of
/// the NT namespace (`\??\`), which only the native calls read, and which
/// becomes the verbatim prefix of Win32 (`\\?\`), for a share
/// `\\?\UNC\`, so that the path is still taken name for name.
fn openable(path: &[u16]) -> PathBuf {
    let text = String::from_utf16_lossy(path);
    match text.strip_prefix(r"\??\") {
        Some(rest) => PathBuf::from(format!(r"\\?\{rest}")),
        None => PathBuf::from(text),
    }
}

/// The list of reboot operations of this system, read through `read` (the
/// registry value, `Ok(None)` if absent), each file examined through
/// `backend`, and how ages are reckoned for the call: by the modification
/// time, or, where the list could not be read, by the newest of the file's
/// times ([`AgeBy::Newest`]).
pub(crate) fn prepare<B: Backend>(
    backend: &B,
    read: impl FnOnce() -> std::io::Result<Option<Vec<u16>>>,
) -> (Pending, AgeBy) {
    match read() {
        Ok(None) => (Pending::none(), AgeBy::Modified),
        Ok(Some(multi)) => (
            Pending::resolved(
                &pending_paths(&multi),
                |path| backend.stat_path(path).ok().map(|meta| meta.identity()),
                |path| std::fs::canonicalize(path).ok(),
            ),
            AgeBy::Modified,
        ),
        Err(_) => (Pending::none(), AgeBy::Newest),
    }
}

/// The value as this platform reads it: on Windows, the registry's (see
/// `remove_empty::windows::pending_value`).
#[cfg(windows)]
pub(crate) fn read_here() -> std::io::Result<Option<Vec<u16>>> {
    crate::remove_empty::pending_value()
}

/// The value as this platform reads it: no other platform has the list, so
/// none, and nothing is read.
#[cfg(not(windows))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is that of the Windows function, which can fail"
)]
pub(crate) const fn read_here() -> std::io::Result<Option<Vec<u16>>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    //! Tests of the list of reboot operations, on every platform.

    use super::*;

    /// UTF-16 units of `text`, with `\0` standing for a NUL.
    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    /// The multi-string is read as Windows writes it: pairs of source and
    /// destination, an empty destination for a deletion, a `!` for a rename
    /// that replaces, two NULs at its end; every path that is not empty is
    /// kept, without its `!`.
    #[test]
    fn the_multi_string_is_parsed() {
        let multi = units(
            "\\??\\C:\\Temp\\nsa1.tmp\0!\\??\\C:\\Program Files\\App\\lib.dll\0\\??\\C:\\old.txt\0\0\0",
        );
        assert_eq!(
            pending_paths(&multi),
            [
                units(r"\??\C:\Temp\nsa1.tmp"),
                units(r"\??\C:\Program Files\App\lib.dll"),
                units(r"\??\C:\old.txt"),
            ]
        );
        assert_eq!(pending_paths(&[]), Vec::<Vec<u16>>::new());
        assert_eq!(pending_paths(&units("\0\0")), Vec::<Vec<u16>>::new());
        assert_eq!(pending_paths(&units("!\0")), Vec::<Vec<u16>>::new());
    }

    /// Paths are compared as Windows compares them: without regard to case,
    /// through any of their prefixes and separators.
    #[test]
    fn paths_are_compared_as_windows_compares_them() {
        let key = |text: &str| path_key(&units(text));
        assert_eq!(key(r"\??\C:\Temp\nsa1.tmp"), r"C:\TEMP\NSA1.TMP");
        assert_eq!(key(r"\\?\c:\temp\NSA1.tmp"), key(r"\??\C:\Temp\nsa1.tmp"));
        assert_eq!(key("C:/Temp/nsa1.tmp"), key(r"C:\Temp\nsa1.tmp"));
        assert_eq!(key(r"\??\UNC\Server\Share\x.tmp"), r"\\SERVER\SHARE\X.TMP");
        assert_eq!(key(r"\\?\unc\server\share\x.tmp"), r"\\SERVER\SHARE\X.TMP");
        assert_eq!(key(r"\\server\share\x.tmp\"), r"\\SERVER\SHARE\X.TMP");
        assert_eq!(key("C:\\Temp\\été.tmp"), "C:\\TEMP\\ÉTÉ.TMP");
        assert_ne!(key(r"C:\Temp\a.tmp"), key(r"C:\Temp\b.tmp"));
        assert_eq!(
            openable(&units(r"\??\C:\Temp\a.tmp")),
            PathBuf::from(r"\\?\C:\Temp\a.tmp")
        );
        assert_eq!(openable(&units("/tmp/a.tmp")), PathBuf::from("/tmp/a.tmp"));
    }

    /// A file is held by the list through its identity (another spelling, a
    /// short name) or its final path; nothing is, by an empty list, nor by
    /// an identity of which a part is unknown.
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
        // A known identity that is not listed, and no final path: not
        // listed. An identity of which a part is unknown, and no final path:
        // it cannot be told, so it is taken to be listed (fail closed).
        assert!(!pending.holds(identity(Some(1), Some(6)), nowhere));
        assert!(pending.holds(identity(Some(1), None), nowhere));
        assert!(pending.holds(identity(None, Some(5)), nowhere));
        assert!(pending.holds(identity(None, None), nowhere));
        // With a final path, the path decides where the identity cannot.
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
        let calls = std::cell::Cell::new(0);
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

    /// An absent list is empty, and ages are reckoned by the modification
    /// time; a list that cannot be read is empty too, but ages are then
    /// reckoned by the newest time (fail closed); a list read is examined
    /// through the backend.
    #[test]
    fn lists_are_prepared_or_fall_back() {
        use crate::remove_empty::portable::PortableBackend;
        assert_eq!(
            prepare(&PortableBackend, || Ok(None)),
            (Pending::none(), AgeBy::Modified)
        );
        assert_eq!(
            prepare(&PortableBackend, || Err(std::io::Error::other("denied"))),
            (Pending::none(), AgeBy::Newest)
        );
        let dir = tempfile::tempdir().expect("a temporary directory");
        let file = dir.path().join("nsa1.tmp");
        std::fs::write(&file, b"").expect("create a file");
        // Written as the list writes it on Unix too: the path after the
        // prefix of the NT namespace, which is removed to examine it.
        let mut multi = units(r"\??\");
        multi.extend(file.as_os_str().to_string_lossy().encode_utf16());
        multi.extend([0, 0, 0]);
        let (pending, by) = prepare(&PortableBackend, || Ok(Some(multi)));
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
        assert!(matches!(read_here(), Ok(None)));
    }

    /// The system's own list, read from the registry as every judgement of
    /// a file on disk reads it (Windows alone; nothing is written: the value
    /// is usually absent, and only an administrator may write it): it is
    /// readable without privilege, and what it holds parses, each entry
    /// examined without error, the temporary folder of the test on none.
    #[cfg(windows)]
    #[test]
    fn the_systems_list_is_read_from_the_registry() {
        use crate::remove_empty::portable::PortableBackend;
        let value = read_here().expect("the session manager's key is readable by every user");
        let entries = value.as_deref().map_or_else(Vec::new, pending_paths);
        let (pending, by) = prepare(&PortableBackend, || Ok(value.clone()));
        assert_eq!(by, AgeBy::Modified);
        assert_eq!(pending.is_empty(), entries.is_empty());
        let dir = tempfile::tempdir().expect("a temporary directory");
        let file = dir.path().join("a.temp");
        std::fs::write(&file, b"").expect("create a file");
        let identity = crate::remove_empty::identity_at(&file).expect("its identity");
        assert!(
            !pending.holds(identity, || std::fs::canonicalize(&file).ok()),
            "a file just made is on no list"
        );
    }
}
