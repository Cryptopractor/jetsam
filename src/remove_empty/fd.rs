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
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use rustix::fs::{Access, AtFlags, FileType, Mode, OFlags, Stat};

use super::backend::{Backend, Excerpt, Identity, Meta};
use crate::age;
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

/// The flags with which a folder that this process may search but not read
/// is opened, for search alone: `O_SEARCH` of macOS (`O_EXEC | O_DIRECTORY`,
/// `O_EXEC` being `0x40000000` in `<sys/fcntl.h>`), never inherited. Such a
/// descriptor serves the `*at` calls (`fstatat`, `openat`, `unlinkat`,
/// `faccessat`), `fstat` and `F_GETPATH`, which are all that the parent of
/// a target needs; it cannot be listed, and the parent never is.
#[cfg(target_vendor = "apple")]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is that of the platforms that have no such flag"
)]
fn search_flags() -> Option<OFlags> {
    /// `O_EXEC` of macOS `<sys/fcntl.h>`.
    const EXEC: u32 = 0x4000_0000;
    Some(OFlags::from_bits_retain(EXEC) | OFlags::DIRECTORY | OFlags::CLOEXEC)
}

/// The flags with which a folder that this process may search but not read
/// is opened on Linux: `O_PATH`, whose descriptor serves the `*at` calls,
/// `fstat` and `/proc/self/fd` (see the macOS version).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is that of the platforms that have no such flag"
)]
fn search_flags() -> Option<OFlags> {
    Some(OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC)
}

/// Other Unix systems: no flag that rustix offers opens a folder for search
/// alone, so a folder that cannot be read is refused, as before.
#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
fn search_flags() -> Option<OFlags> {
    None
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
    // The width of ino_t differs between systems too, and inodes are only
    // compared for equality as well; they are widened, without loss, to the
    // 128 bits that the file identifiers of Windows need (see Identity).
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    let inode = u128::from(stat.st_ino as u64);
    Meta {
        kind,
        device: Some(device),
        inode: Some(inode),
        // Read only from open directories (see mount_id).
        mount: None,
        // The owner and the sticky bit decide who may remove an entry from a
        // sticky directory such as /tmp (see removal_blocker).
        owner: Some(stat.st_uid),
        sticky: Mode::from_raw_mode(stat.st_mode).contains(Mode::SVTX),
        immutable: immutable(stat),
        newest: newest(stat),
        modified: modified(stat),
    }
}

/// The size in bytes of the open file `file`.
fn size_of(file: &OwnedFd) -> io::Result<u64> {
    // A size is never negative; a conversion that fails would be a broken
    // kernel, and is reported as an error rather than read as a size.
    u64::try_from(rustix::fs::fstat(file)?.st_size).map_err(io::Error::other)
}

/// The newest of the modification, status-change and (on Apple systems,
/// which record it in `stat`) birth times of `stat`, from which a file's
/// age is reckoned (see [`crate::age`]). Linux keeps the birth time out of
/// `stat`; there the change time, which is never older, decides.
fn newest(stat: &Stat) -> Option<SystemTime> {
    // The widths of time_t and of the nanoseconds differ between systems;
    // both are widened to i64, without loss.
    // The nanoseconds are below 10^9, so no conversion can wrap.
    #[allow(
        clippy::unnecessary_cast,
        clippy::useless_conversion,
        clippy::cast_possible_wrap
    )]
    let times = [
        age::unix_time(stat.st_mtime as i64, stat.st_mtime_nsec as i64),
        age::unix_time(stat.st_ctime as i64, stat.st_ctime_nsec as i64),
        birth(stat),
    ];
    age::newest(times)
}

/// The modification time of `stat`, from which a file's age is reckoned
/// (see [`crate::age`]).
fn modified(stat: &Stat) -> Option<SystemTime> {
    // As in newest: widened to i64, without loss.
    #[allow(
        clippy::unnecessary_cast,
        clippy::useless_conversion,
        clippy::cast_possible_wrap
    )]
    age::unix_time(stat.st_mtime as i64, stat.st_mtime_nsec as i64)
}

/// The birth time of `stat`, which Apple systems record.
#[cfg(target_vendor = "apple")]
fn birth(stat: &Stat) -> Option<SystemTime> {
    #[allow(
        clippy::unnecessary_cast,
        clippy::useless_conversion,
        clippy::cast_possible_wrap
    )]
    age::unix_time(stat.st_birthtime as i64, stat.st_birthtime_nsec as i64)
}

/// Other Unix systems keep no birth time in `stat`.
#[cfg(not(target_vendor = "apple"))]
fn birth(_stat: &Stat) -> Option<SystemTime> {
    None
}

/// The mount ID of the open directory `dir`, which tells a bind mount from
/// its parent although both have the same device: from `statx` (Linux 5.8
/// and later), or, where `statx` does not give it, from the `mnt_id` line
/// of `/proc/self/fdinfo/<fd>` (Linux 3.15 and later), as the Python
/// package reads it (finding WALK-3 of the final review of the Windows
/// engines: on Linux 4.11 to 5.7, the kernels of RHEL 8, Debian 10 and
/// Ubuntu 20.04, the crate compared the device alone, entered a bind mount
/// of the same file system, and deleted junk of a folder outside the tree,
/// where the Python package refused the mount). What remains: a kernel
/// older than 3.15, or a system without `/proc`, gives neither, and then
/// only the device is compared, in both libraries.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn mount_id(dir: &OwnedFd) -> Option<u64> {
    statx_mount_id(dir).or_else(|| fdinfo_mount_id(dir))
}

/// The mount ID of the open directory `dir` from `statx`, where the kernel
/// gives it (5.8 and later; older kernels leave `STATX_MNT_ID` out of the
/// mask, and kernels before 4.11 have no `statx`).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn statx_mount_id(dir: &OwnedFd) -> Option<u64> {
    use rustix::fs::StatxFlags;
    // An empty path with EMPTY_PATH asks about the open directory itself.
    let statx = rustix::fs::statx(dir, c"", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).ok()?;
    StatxFlags::from_bits_retain(statx.stx_mask)
        .contains(StatxFlags::MNT_ID)
        .then_some(statx.stx_mnt_id)
}

/// The mount ID of the open directory `dir` from `/proc/self/fdinfo`, which
/// describes the open descriptor itself, whatever has happened to its name.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn fdinfo_mount_id(dir: &OwnedFd) -> Option<u64> {
    use std::os::fd::AsRawFd;
    mount_id_line(&std::fs::read_to_string(format!("/proc/self/fdinfo/{}", dir.as_raw_fd())).ok()?)
}

/// The number of the `mnt_id:` line of the text of a `/proc/self/fdinfo`
/// file, if it has one that reads as a number.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn mount_id_line(fdinfo: &str) -> Option<u64> {
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
}

/// Other systems have no mount ID; their mount points have devices of
/// their own, which are compared instead.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn mount_id(_dir: &OwnedFd) -> Option<u64> {
    None
}

/// The path of the open directory `dir`, as the kernel of macOS reads it
/// back from the descriptor (`fcntl` with `F_GETPATH`), links resolved.
#[cfg(target_vendor = "apple")]
fn open_path(dir: &OwnedFd) -> Option<PathBuf> {
    rustix::fs::getpath(dir)
        .ok()
        .map(|path| PathBuf::from(OsStr::from_bytes(path.as_bytes())))
}

/// The path of the open directory `dir`, as Linux reads it back from the
/// descriptor (the link `/proc/self/fd/N`); nothing where `/proc` is not
/// mounted, or where what it reads back is no path to the directory (see
/// [`usable`]).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_path(dir: &OwnedFd) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    usable(std::fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd())).ok()?)
}

/// `path`, as Linux read it back from a descriptor, if it is a path that
/// can name the directory: absolute, and not the name of a directory that
/// has been deleted (the kernel then adds ` (deleted)`). Anything else is
/// nothing, and the walk falls back on the canonical path, checked by
/// identity, as the Python package does (finding WALK-7 of the final review
/// of the Windows engines: the crate used whatever it read).
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn usable(path: PathBuf) -> Option<PathBuf> {
    (path.is_absolute() && !path.as_os_str().as_bytes().ends_with(b" (deleted)")).then_some(path)
}

/// Other Unix systems give no path back from a descriptor; the walk then
/// compares the canonical path of the parent with the open directory.
#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
fn open_path(_dir: &OwnedFd) -> Option<PathBuf> {
    None
}

/// Asks the kernel whether the entry `name` of `dir` may be deleted by this
/// process, access control lists included: `_DELETE_OK` is the access mode
/// of macOS for exactly that question, and `faccessat` answers it without
/// following a symbolic link.
#[cfg(target_vendor = "apple")]
pub(crate) fn deletable<Fd: std::os::fd::AsFd>(dir: Fd, name: &OsStr) -> io::Result<()> {
    /// `_DELETE_OK` of macOS `<sys/unistd.h>`.
    const DELETE_OK: i32 = 0x1000;
    Ok(rustix::fs::accessat(
        dir,
        name,
        Access::from_bits_retain(DELETE_OK),
        AtFlags::SYMLINK_NOFOLLOW,
    )?)
}

/// Other Unix systems have no such question to ask; their refusals that
/// stat cannot show (the immutable attribute of Linux) surface when the
/// removal is attempted.
#[cfg(not(target_vendor = "apple"))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is that of the macOS function, which can fail"
)]
pub(crate) fn deletable<Fd: std::os::fd::AsFd>(_dir: Fd, _name: &OsStr) -> io::Result<()> {
    Ok(())
}

impl Backend for FdBackend {
    type Dir = OwnedFd;

    fn pins_folders(&self) -> bool {
        // No open descriptor stops another process from renaming or moving
        // a directory (rename(2) knows nothing of sharing), so the walk looks
        // at the chain of directories instead (see walk.rs).
        false
    }

    fn open_dir(&self, path: &Path) -> io::Result<OwnedFd> {
        // Used only for the parent of the target, where following links is
        // expected (a path through a linked folder is still that folder).
        // The `?` turns rustix's Errno into an io::Error with its kind. A
        // folder that this process may search but not read (mode 111) is
        // opened for search alone, where the system allows it (see
        // search_flags): the parent of a target is never listed, only
        // searched (a minor finding of the hostile review of 0.4.0: such a
        // parent was refused).
        match (
            rustix::fs::open(path, directory_flags(), Mode::empty()),
            search_flags(),
        ) {
            (Err(rustix::io::Errno::ACCESS), Some(search)) => {
                Ok(rustix::fs::open(path, search, Mode::empty())?)
            }
            (opened, _) => Ok(opened?),
        }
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
        // happened to its name since it was opened, with its mount.
        let mut meta = meta_of(&rustix::fs::fstat(dir)?);
        meta.mount = mount_id(dir);
        Ok(meta)
    }

    fn stat_path(&self, path: &Path) -> io::Result<Meta> {
        // stat follows every link, the last one included: what the path
        // names now, for the comparison with the parent opened by path.
        Ok(meta_of(&rustix::fs::stat(path)?))
    }

    fn dir_path(&self, dir: &OwnedFd) -> Option<PathBuf> {
        open_path(dir)
    }

    fn named_streams(&self, _dir: &OwnedFd) -> io::Result<bool> {
        // Unix files have no named data streams; their extended attributes
        // are left out by design (see the README).
        Ok(false)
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

    fn unlink_at(&self, dir: &OwnedFd, name: &OsStr, _expected: Identity) -> io::Result<()> {
        // unlinkat without REMOVEDIR never removes a directory (EISDIR or
        // EPERM), and removing a link removes only the link: the name that
        // was checked is the only thing that can go. Unix has no way to bind
        // the unlinking of a name to the object examined under it, so the
        // expected identity cannot be held to; the walk examined the name
        // just before (the last instant of the README).
        Ok(rustix::fs::unlinkat(dir, name, AtFlags::empty())?)
    }

    fn rmdir_at(&self, dir: &OwnedFd, name: &OsStr, _expected: Identity) -> io::Result<()> {
        // The walk compares the directory under the name with the one it
        // walked just before this, and again before it lists it anew after
        // ENOTEMPTY; rmdir itself cannot be bound to an identity.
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
            Access::WRITE_OK | Access::EXEC_OK,
            AtFlags::empty(),
        )?)
    }

    fn check_deletable(&self, dir: &OwnedFd, name: &OsStr) -> io::Result<()> {
        deletable(dir, name)
    }

    fn read_at(&self, dir: &OwnedFd, name: &OsStr, offset: u64, len: usize) -> io::Result<Excerpt> {
        // Relative to the folder's descriptor, never following a link, and
        // never waiting on a pipe put in the file's place (O_NONBLOCK): what
        // opens must then be a regular file, which fstat tells.
        let file = rustix::fs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let meta = meta_of(&rustix::fs::fstat(&file)?);
        if meta.kind != FileKind::RegularFile {
            return Err(io::Error::other("it is not a regular file"));
        }
        let mut bytes = vec![0; len];
        let mut filled = 0;
        // pread until the bytes asked for are read or the file ends.
        while filled < len {
            let at = offset.saturating_add(filled as u64);
            let count = rustix::io::pread(&file, &mut bytes[filled..], at)?;
            if count == 0 {
                break;
            }
            filled += count;
        }
        bytes.truncate(filled);
        Ok(Excerpt {
            bytes,
            size: size_of(&file)?,
            identity: meta.identity(),
            newest: meta.newest,
        })
    }

    fn effective_uid(&self) -> Option<u32> {
        // The user the kernel checks permissions against, for the sticky
        // rule; geteuid cannot fail.
        Some(rustix::process::geteuid().as_raw())
    }
}

#[cfg(test)]
mod tests {
    //! Tests of the conversion of statuses that no ordinary file can give.

    use super::*;

    /// A type that is none of the known ones (the whiteout of a union
    /// mount, which no ordinary user can create) is reported as Other.
    #[test]
    fn unknown_types_are_other() {
        let dir =
            rustix::fs::open(".", directory_flags(), Mode::empty()).expect("open a directory");
        let mut stat = rustix::fs::fstat(&dir).expect("fstat");
        // The type bits of S_IFWHT, the whiteout of the BSDs and macOS.
        let type_mask: rustix::fs::RawMode = 0o170_000;
        let whiteout: rustix::fs::RawMode = 0o160_000;
        stat.st_mode = (stat.st_mode & !type_mask) | whiteout;
        assert_eq!(meta_of(&stat).kind, FileKind::Other);
    }

    /// A folder that may be searched but not read (mode 111) is opened for
    /// search where the system allows it, and serves the parent of a
    /// target: a cleaning of a folder inside it cleans it, and a removal is
    /// refused only because the parent cannot be written. The superuser
    /// reads every folder, and opens it as usual.
    #[test]
    fn search_only_parents_are_opened_for_search() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("a temporary directory");
        let parent = dir.path().join("p");
        let target = parent.join("t");
        std::fs::create_dir_all(&target).expect("create the folders");
        std::fs::write(target.join("a.temp"), b"").expect("create a file");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o111))
            .expect("chmod 111");
        let opened = FdBackend.open_dir(&parent);
        let cleaned = crate::clean_dir(&target, &crate::Options::new());
        let removed = crate::remove_empty_dir(&target, &crate::Options::new());
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 755");
        let parent_meta = FdBackend.stat_dir(&opened.expect("opened for search"));
        assert_eq!(parent_meta.expect("its status").kind, FileKind::Directory);
        assert_eq!(cleaned.expect("cleaned").removed, [target.join("a.temp")]);
        let root = rustix::process::geteuid().is_root();
        assert_eq!(removed.is_err(), !root, "{removed:?}");
    }

    /// The `mnt_id` line of a `/proc/self/fdinfo` file is read as the mount
    /// ID; a file without one, or with one that is no number, gives none.
    #[test]
    fn mount_ids_are_read_from_fdinfo() {
        assert_eq!(
            mount_id_line("pos:\t0\nflags:\t02100000\nmnt_id:\t25\nino:\t2\n"),
            Some(25)
        );
        assert_eq!(mount_id_line("pos:\t0\nflags:\t02100000\n"), None);
        assert_eq!(mount_id_line("mnt_id:\tmany\n"), None);
        assert_eq!(mount_id_line(""), None);
    }

    /// Where statx gives no mount ID (Linux before 5.8), `/proc` gives the
    /// same one: the two readings agree on every kernel that has both.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn mount_ids_agree_between_statx_and_fdinfo() {
        let dir =
            rustix::fs::open(".", directory_flags(), Mode::empty()).expect("open a directory");
        let from_fdinfo = fdinfo_mount_id(&dir);
        assert!(from_fdinfo.is_some(), "/proc gives the mount ID");
        // Where statx gives no mount ID (the pipeline's runner gives none),
        // there is nothing to compare; written as one assertion, so that no
        // line runs only where it gives one.
        let from_statx = statx_mount_id(&dir);
        assert!(
            from_statx.is_none() || from_statx == from_fdinfo,
            "{from_statx:?}"
        );
        assert_eq!(mount_id(&dir), from_fdinfo);
    }

    /// A path read back from `/proc` is used only if it can name the
    /// directory: absolute, and not that of a deleted directory.
    #[test]
    fn paths_read_back_must_be_usable() {
        assert_eq!(
            usable(PathBuf::from("/srv/data")),
            Some(PathBuf::from("/srv/data"))
        );
        assert_eq!(usable(PathBuf::from("/srv/gone (deleted)")), None);
        assert_eq!(usable(PathBuf::from("anon_inode:[eventfd]")), None);
    }
}
