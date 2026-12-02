/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The portable backend of the removal, built on the path-based functions
 * of the standard library: the backend for any platform with neither the
 * Unix *at system calls nor the Windows handle-based backend, and on Unix
 * and Windows a second backend that the tests run every scenario against.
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

//! The portable backend: paths and the standard library.
//!
//! Every entry is examined without following symbolic links and checked
//! again just before it is removed, and Windows reparse points (junctions,
//! links and placeholders) are never entered. What paths cannot give is
//! the guarantee of the Unix backend under concurrent change: every
//! operation resolves its path afresh, so a directory of the tree replaced
//! by a link or a junction *after* it was opened sends later operations
//! through the link. Inside a junk directory, where every regular file is
//! junk whatever its name, that would delete files outside the tree. The
//! invariant therefore holds here only for a tree that nobody else changes
//! during the removal, and this backend is never the one a platform with a
//! handle-based backend uses: Unix has the directory handles and `*at`
//! system calls of `fd.rs`, and Windows, where a junction needs no privilege
//! at all, the handles and relative opens of `windows.rs` (finding C2 of the
//! hostile review of 30th November 2026 staged exactly this attack against
//! this backend on Windows).
//!
//! On Unix and Windows this backend is compiled for the tests alone, which
//! run the same cases against it as against the platform's own backend.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

use super::backend::{Backend, Excerpt, Identity, Meta};
use crate::is_junk::FileKind;

/// The backend that works through paths.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PortableBackend;

/// Converts the metadata of the standard library into [`Meta`].
fn meta_of(metadata: &fs::Metadata) -> Meta {
    // The same classification of kinds as is_junk uses (links first, then
    // Windows reparse points, then the rest).
    let kind = FileKind::of(metadata);
    // On Unix the standard library exposes the device, the owner and the
    // mode bits, so mount points and sticky directories are detected exactly
    // as the descriptor backend detects them (S_ISVTX is 0o1000).
    #[cfg(unix)]
    let (device, inode, owner, sticky) = {
        use std::os::unix::fs::MetadataExt;
        (
            Some(metadata.dev()),
            // Widened without loss to the width of every identity (see
            // Identity in backend.rs).
            Some(u128::from(metadata.ino())),
            Some(metadata.uid()),
            metadata.mode() & 0o1000 != 0,
        )
    };
    // Elsewhere none of these is available from the stable standard
    // library; None makes the checks that use them pass rather than guess.
    #[cfg(not(unix))]
    let (device, inode, owner, sticky) = (None, None, None, false);
    #[cfg(target_os = "macos")]
    let immutable = {
        use std::os::macos::fs::MetadataExt;
        /// `UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND` of `<sys/stat.h>`.
        const BLOCKING_FLAGS: u32 = 0x0000_0002 | 0x0000_0004 | 0x0002_0000 | 0x0004_0000;
        metadata.st_flags() & BLOCKING_FLAGS != 0
    };
    // A read-only Windows file cannot be deleted, nor can a read-only
    // folder (Explorer marks a folder customised with desktop.ini so).
    #[cfg(windows)]
    let immutable = matches!(kind, FileKind::RegularFile | FileKind::Directory)
        && metadata.permissions().readonly();
    // Linux keeps its immutable attribute out of stat, so it cannot be
    // predicted here; a refusal then surfaces when the removal is attempted.
    #[cfg(not(any(target_os = "macos", windows)))]
    let immutable = false;
    Meta {
        kind,
        device,
        inode,
        // Paths give no mount identity; devices are compared instead.
        mount: None,
        owner,
        sticky,
        immutable,
        // The times that the standard library gives (see crate::age).
        newest: crate::age::of_metadata(metadata),
        modified: crate::age::known(metadata.modified().ok()),
    }
}

/// The status of the file that `metadata` describes, which must be a
/// regular file: anything else is refused, as a reading refuses it (see
/// [`PortableBackend::read_at`]). On Windows the standard library opens no
/// folder, so nothing that the reading opens there is any other kind; the
/// check is made all the same, and tested apart.
fn regular(metadata: &fs::Metadata) -> io::Result<Meta> {
    let meta = meta_of(metadata);
    if meta.kind == FileKind::RegularFile {
        Ok(meta)
    } else {
        Err(io::Error::other("it is not a regular file"))
    }
}

impl Backend for PortableBackend {
    type Dir = PathBuf;

    fn pins_folders(&self) -> bool {
        // A path holds nothing open, so nothing stops a directory from
        // leaving its place; the walk looks at the chain of directories
        // instead (see walk.rs).
        false
    }

    fn open_dir(&self, path: &Path) -> io::Result<PathBuf> {
        // "Opening" a directory is checking it is one; fs::metadata follows
        // links, as opening the parent should.
        if fs::metadata(path)?.is_dir() {
            Ok(path.to_path_buf())
        } else {
            Err(io::Error::from(io::ErrorKind::NotADirectory))
        }
    }

    fn open_dir_at(&self, dir: &PathBuf, name: &OsStr) -> io::Result<PathBuf> {
        let path = dir.join(name);
        // symlink_metadata does not follow the last component, so a link (or
        // a Windows junction) is refused rather than entered. Unlike the
        // descriptor backend, nothing can stop a component *above* this one
        // from being swapped for a link afterwards; see the module docs.
        if FileKind::of(&fs::symlink_metadata(&path)?) == FileKind::Directory {
            Ok(path)
        } else {
            Err(io::Error::from(io::ErrorKind::NotADirectory))
        }
    }

    fn stat_at(&self, dir: &PathBuf, name: &OsStr) -> io::Result<Meta> {
        // lstat: the entry itself, never what a link points to.
        Ok(meta_of(&fs::symlink_metadata(dir.join(name))?))
    }

    fn stat_dir(&self, dir: &PathBuf) -> io::Result<Meta> {
        Ok(meta_of(&fs::metadata(dir)?))
    }

    fn stat_path(&self, path: &Path) -> io::Result<Meta> {
        // The same question as stat_dir, here: a "directory" is its path.
        Ok(meta_of(&fs::metadata(path)?))
    }

    fn dir_path(&self, _dir: &PathBuf) -> Option<PathBuf> {
        // A "directory" here is the path as given, not something opened:
        // there is nothing to read a path back from. The walk compares the
        // canonical path with the status of the path instead.
        None
    }

    fn named_streams(&self, _dir: &PathBuf) -> io::Result<bool> {
        // Paths give no portable way to enumerate the streams of a folder;
        // this backend is never the one Windows uses (see the module docs).
        Ok(false)
    }

    fn list(&self, dir: &PathBuf) -> io::Result<Vec<OsString>> {
        // read_dir never yields "." or ".."; the first failing entry fails
        // the whole listing (collect stops at the first Err).
        fs::read_dir(dir)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect()
    }

    fn read_at(&self, dir: &PathBuf, name: &OsStr, offset: u64, len: usize) -> io::Result<Excerpt> {
        // By path: the stop-gap of this backend (see the module docs). The
        // status is read from the open file, and anything but a regular file
        // is refused.
        let mut file = fs::File::open(dir.join(name))?;
        let metadata = file.metadata()?;
        let meta = regular(&metadata)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut bytes = Vec::new();
        file.take(len as u64).read_to_end(&mut bytes)?;
        Ok(Excerpt {
            bytes,
            size: metadata.len(),
            identity: meta.identity(),
            newest: meta.newest,
        })
    }

    fn unlink_at(&self, dir: &PathBuf, name: &OsStr, _expected: Identity) -> io::Result<()> {
        // remove_file never removes a directory, and removes a link rather
        // than its target. A path cannot be bound to an identity.
        fs::remove_file(dir.join(name))
    }

    fn rmdir_at(&self, dir: &PathBuf, name: &OsStr, _expected: Identity) -> io::Result<()> {
        // remove_dir (not remove_dir_all): it refuses a directory that is not
        // empty, the last line of defence against a late arrival.
        fs::remove_dir(dir.join(name))
    }

    fn check_writable(&self, dir: &PathBuf) -> io::Result<()> {
        // On Unix the question can be asked by path, as the descriptor
        // backend asks it through its handle: write and search permission
        // on the folder. Elsewhere the standard library has no portable way
        // to ask; a refusal shows up when the removal is attempted.
        #[cfg(unix)]
        {
            use rustix::fs::Access;
            Ok(rustix::fs::access(
                dir.as_path(),
                Access::WRITE_OK | Access::EXEC_OK,
            )?)
        }
        #[cfg(not(unix))]
        {
            let _ = dir;
            Ok(())
        }
    }

    fn check_deletable(&self, dir: &PathBuf, name: &OsStr) -> io::Result<()> {
        // On macOS the question can be asked by path as well, relative to
        // the current directory; elsewhere there is nothing more to ask.
        #[cfg(target_vendor = "apple")]
        {
            super::fd::deletable(rustix::fs::CWD, dir.join(name).as_os_str())
        }
        #[cfg(not(target_vendor = "apple"))]
        {
            let _ = (dir, name);
            Ok(())
        }
    }

    fn effective_uid(&self) -> Option<u32> {
        None
    }
}

#[cfg(test)]
mod tests {
    //! Tests of the pieces of the path-based backend that the scenarios of
    //! `super::super::tests` reach on some platforms alone.

    use super::*;

    /// A reading accepts a regular file and refuses anything else, here a
    /// folder, on every platform (on Windows the standard library opens no
    /// folder, so the reading itself never meets one there).
    #[test]
    fn only_regular_files_are_read() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let file = dir.path().join("f");
        fs::write(&file, b"").expect("create a file");
        let accepted = regular(&fs::metadata(&file).expect("its status")).expect("a file");
        assert_eq!(accepted.kind, FileKind::RegularFile);
        let refused =
            regular(&fs::metadata(dir.path()).expect("its status")).expect_err("a folder");
        assert_eq!(refused.to_string(), "it is not a regular file");
    }
}
