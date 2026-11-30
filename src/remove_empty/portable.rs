/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The portable backend of the removal, built on the path-based functions
 * of the standard library: the backend for Windows and any platform
 * without the Unix *at system calls.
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
//! again just before it is removed, so the invariant that nothing but junk
//! is removed holds here too. What paths cannot give is the guarantee of
//! the Unix backend against a directory *above* an entry being replaced by
//! a link between the check and the removal; Windows reparse points
//! (junctions, links and placeholders) are never entered.
//!
//! On Unix this backend is compiled for the tests, which run the same
//! cases against it as against the Unix backend.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::backend::{Backend, Meta};
use crate::is_junk::FileKind;

/// The backend that works through paths.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PortableBackend;

/// Converts the metadata of the standard library into [`Meta`].
fn meta_of(metadata: &fs::Metadata) -> Meta {
    let kind = FileKind::of(metadata);
    #[cfg(unix)]
    let (device, owner, sticky) = {
        use std::os::unix::fs::MetadataExt;
        (
            Some(metadata.dev()),
            Some(metadata.uid()),
            metadata.mode() & 0o1000 != 0,
        )
    };
    #[cfg(not(unix))]
    let (device, owner, sticky) = (None, None, false);
    #[cfg(target_os = "macos")]
    let immutable = {
        use std::os::macos::fs::MetadataExt;
        /// `UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND` of `<sys/stat.h>`.
        const BLOCKING_FLAGS: u32 = 0x0000_0002 | 0x0000_0004 | 0x0002_0000 | 0x0004_0000;
        metadata.st_flags() & BLOCKING_FLAGS != 0
    };
    // A read-only Windows file cannot be deleted.
    #[cfg(windows)]
    let immutable = kind == FileKind::RegularFile && metadata.permissions().readonly();
    #[cfg(not(any(target_os = "macos", windows)))]
    let immutable = false;
    Meta {
        kind,
        device,
        owner,
        sticky,
        immutable,
    }
}

impl Backend for PortableBackend {
    type Dir = PathBuf;

    fn open_dir(&self, path: &Path) -> io::Result<PathBuf> {
        if fs::metadata(path)?.is_dir() {
            Ok(path.to_path_buf())
        } else {
            Err(io::Error::from(io::ErrorKind::NotADirectory))
        }
    }

    fn open_dir_at(&self, dir: &PathBuf, name: &OsStr) -> io::Result<PathBuf> {
        let path = dir.join(name);
        if FileKind::of(&fs::symlink_metadata(&path)?) == FileKind::Directory {
            Ok(path)
        } else {
            Err(io::Error::from(io::ErrorKind::NotADirectory))
        }
    }

    fn stat_at(&self, dir: &PathBuf, name: &OsStr) -> io::Result<Meta> {
        Ok(meta_of(&fs::symlink_metadata(dir.join(name))?))
    }

    fn stat_dir(&self, dir: &PathBuf) -> io::Result<Meta> {
        Ok(meta_of(&fs::metadata(dir)?))
    }

    fn list(&self, dir: &PathBuf) -> io::Result<Vec<OsString>> {
        fs::read_dir(dir)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect()
    }

    fn unlink_at(&self, dir: &PathBuf, name: &OsStr) -> io::Result<()> {
        fs::remove_file(dir.join(name))
    }

    fn rmdir_at(&self, dir: &PathBuf, name: &OsStr) -> io::Result<()> {
        fs::remove_dir(dir.join(name))
    }

    fn check_writable(&self, _dir: &PathBuf) -> io::Result<()> {
        // The standard library has no portable way to ask; a refusal shows
        // up when the removal is attempted.
        Ok(())
    }

    fn effective_uid(&self) -> Option<u32> {
        None
    }
}
