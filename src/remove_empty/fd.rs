/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The Unix backend of the removal: every operation works relative to an
 * open directory handle and never follows a symbolic link, so a tree that
 * changes during a removal cannot redirect it outside itself.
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

//! The Unix backend: directory handles and the `*at` system calls.
//!
//! The directory being removed is opened once with `O_NOFOLLOW`, and every
//! later operation names an entry relative to an open directory
//! (`openat`, `fstatat`, `unlinkat`), so replacing a directory with a
//! symbolic link mid-removal cannot send the removal elsewhere. This is
//! the technique the Rust standard library adopted for `remove_dir_all`
//! after CVE-2022-21658.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};

use super::backend::{Backend, Meta};
use crate::is_junk::FileKind;

/// The backend that works through open directory handles.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FdBackend;

/// The flags with which every directory is opened: for reading, never
/// inherited by child processes, and failing if it is not a directory.
fn directory_flags() -> OFlags {
    // RDONLY: reading the entries is all a handle is used for.
    // DIRECTORY: the open fails (ENOTDIR) if a file was swapped in.
    // CLOEXEC: a program this process starts never inherits the handle.
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC
}

/// Whether a macOS file is marked immutable or append-only, by the user or
/// by the system (`chflags uchg`, `uappnd`, `schg`, `sappnd`).
#[cfg(target_vendor = "apple")]
fn immutable(stat: &Stat) -> bool {
    /// `UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND` of `<sys/stat.h>`.
    const BLOCKING_FLAGS: u32 = 0x0000_0002 | 0x0000_0004 | 0x0002_0000 | 0x0004_0000;
    stat.st_flags & BLOCKING_FLAGS != 0
}

/// Other Unix systems expose no such flags through `stat`.
#[cfg(not(target_vendor = "apple"))]
fn immutable(_stat: &Stat) -> bool {
    false
}

/// Converts the result of `fstat` or `fstatat` into [`Meta`].
fn meta_of(stat: &Stat) -> Meta {
    // The type bits of st_mode, mapped one to one; Unknown covers what no
    // ordinary user can create (union-mount whiteouts), so no test reaches
    // that arm.
    let kind = match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => FileKind::RegularFile,
        FileType::Directory => FileKind::Directory,
        FileType::Symlink => FileKind::Symlink,
        FileType::Fifo => FileKind::Fifo,
        FileType::Socket => FileKind::Socket,
        FileType::CharacterDevice => FileKind::CharDevice,
        FileType::BlockDevice => FileKind::BlockDevice,
        FileType::Unknown => FileKind::Other,
    };
    // The width and signedness of dev_t differ between systems; devices
    // are only ever compared for equality, which any injective conversion
    // preserves.
    #[allow(
        clippy::cast_sign_loss,
        clippy::unnecessary_cast,
        clippy::useless_conversion
    )]
    let device = stat.st_dev as u64;
    Meta {
        kind,
        device: Some(device),
        // The owner and the sticky bit decide who may remove an entry from a
        // sticky directory such as /tmp (see removal_blocker).
        owner: Some(stat.st_uid),
        sticky: Mode::from_raw_mode(stat.st_mode).contains(Mode::SVTX),
        immutable: immutable(stat),
    }
}

impl Backend for FdBackend {
    type Dir = OwnedFd;

    fn open_dir(&self, path: &Path) -> io::Result<OwnedFd> {
        // Used only for the parent of the target, where following links is
        // expected (a path through a linked folder is still that folder).
        // The `?` turns rustix's Errno into an io::Error with its kind.
        Ok(rustix::fs::open(path, directory_flags(), Mode::empty())?)
    }

    fn open_dir_at(&self, dir: &OwnedFd, name: &OsStr) -> io::Result<OwnedFd> {
        // openat resolves the name inside the open directory, and NOFOLLOW
        // makes a symbolic link fail (ELOOP) instead of being followed: this
        // is what stops a directory swapped for a link from redirecting the
        // removal outside the tree.
        Ok(rustix::fs::openat(
            dir,
            name,
            directory_flags() | OFlags::NOFOLLOW,
            Mode::empty(),
        )?)
    }

    fn stat_at(&self, dir: &OwnedFd, name: &OsStr) -> io::Result<Meta> {
        // fstatat with SYMLINK_NOFOLLOW is lstat relative to the handle: a
        // link reports itself, never its target.
        Ok(meta_of(&rustix::fs::statat(
            dir,
            name,
            AtFlags::SYMLINK_NOFOLLOW,
        )?))
    }

    fn stat_dir(&self, dir: &OwnedFd) -> io::Result<Meta> {
        // The metadata of the very directory the handle holds, whatever has
        // happened to its name since it was opened.
        Ok(meta_of(&rustix::fs::fstat(dir)?))
    }

    fn list(&self, dir: &OwnedFd) -> io::Result<Vec<OsString>> {
        // read_from opens the directory afresh through the handle, so the
        // handle's own position is untouched and the listing can be redone.
        let mut names = Vec::new();
        for entry in rustix::fs::Dir::read_from(dir)? {
            // Names are bytes on Unix; they are kept as bytes (no UTF-8
            // decoding), so names that are not valid UTF-8 survive intact.
            let bytes = entry?.file_name().to_bytes().to_vec();
            // Every directory lists itself and its parent; neither is an
            // entry to judge.
            if bytes != b"." && bytes != b".." {
                names.push(OsStr::from_bytes(&bytes).to_owned());
            }
        }
        Ok(names)
    }

    fn unlink_at(&self, dir: &OwnedFd, name: &OsStr) -> io::Result<()> {
        // unlinkat without REMOVEDIR never removes a directory (EISDIR or
        // EPERM), and removing a link removes only the link: the name that
        // was checked is the only thing that can go.
        Ok(rustix::fs::unlinkat(dir, name, AtFlags::empty())?)
    }

    fn rmdir_at(&self, dir: &OwnedFd, name: &OsStr) -> io::Result<()> {
        // REMOVEDIR is rmdir: it refuses (ENOTEMPTY) a directory that is not
        // empty, which is the atomic last line of defence if something
        // arrived after the directory's entries were dealt with.
        Ok(rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR)?)
    }

    fn check_writable(&self, dir: &OwnedFd) -> io::Result<()> {
        // Removing an entry needs write and search permission on the
        // directory. The real and effective users of jetsam are the same
        // (it is never installed set-user-ID), so the plain check suffices.
        Ok(rustix::fs::accessat(
            dir,
            ".",
            rustix::fs::Access::WRITE_OK | rustix::fs::Access::EXEC_OK,
            AtFlags::empty(),
        )?)
    }

    fn effective_uid(&self) -> Option<u32> {
        // The user the kernel checks permissions against, for the sticky
        // rule; geteuid cannot fail.
        Some(rustix::process::geteuid().as_raw())
    }
}
