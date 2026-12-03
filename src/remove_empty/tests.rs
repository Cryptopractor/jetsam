/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * Tests of the removal algorithm against both backends, with failures,
 * races and unusual metadata injected through a wrapping backend.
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

//! Tests of the removal algorithm.
//!
//! Every scenario runs against every backend of the platform: the
//! path-based one everywhere, and the handle-based one of Unix or of
//! Windows (see `both_backends!`). [`Faulty`] wraps a backend
//! and calls a hook before each operation; the hook can act on the file
//! system as another process would (to stage a race) or return an error to
//! inject. A second hook can alter the metadata an operation returns, to
//! stage mount points, flags and sticky directories that an ordinary user
//! cannot create.

// Each scenario takes its backend by value on purpose: every test gets a
// fresh backend that it may move into a `Faulty` wrapper.
#![allow(clippy::needless_pass_by_value)]

use std::cell::RefCell;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::is_junk::AgeBy;
use crate::pending::Pending;

use super::RemoveOutcome;
use super::backend::{
    Backend, Excerpt, IN_USE, Identity, MOVED, MOVED_CLEANING, Meta, UNIDENTIFIED,
    refused as refused_as,
};
#[cfg(unix)]
use super::fd::FdBackend;
use super::portable::PortableBackend;
use super::walk::{self, MAX_RELISTS};
#[cfg(windows)]
use super::windows::WindowsBackend;
use crate::data::Platform;
use crate::error::{JetsamError, NonJunkReason};
use crate::is_junk::{FileKind, Judge};
use crate::options::Options;

/// The operations of a [`Backend`], as the hooks see them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// [`Backend::open_dir`].
    OpenDir,
    /// [`Backend::open_dir_at`].
    OpenDirAt,
    /// [`Backend::stat_at`].
    StatAt,
    /// [`Backend::stat_dir`].
    StatDir,
    /// [`Backend::stat_path`].
    StatPath,
    /// [`Backend::dir_path`] (an injected error makes it give nothing).
    DirPath,
    /// [`Backend::list`].
    List,
    /// [`Backend::named_streams`].
    Streams,
    /// [`Backend::unlink_at`].
    Unlink,
    /// [`Backend::rmdir_at`].
    Rmdir,
    /// [`Backend::check_writable`].
    Writable,
    /// [`Backend::check_deletable`].
    Deletable,
    /// [`Backend::read_at`].
    Read,
}

/// Called before each operation with the operation and the name it
/// concerns (empty when it concerns no name); returns an error to inject.
type Hook = Box<dyn FnMut(Op, &OsStr) -> Option<io::Error>>;

/// Called with the metadata an operation returns; returns the metadata to
/// pass on.
type MetaHook = Box<dyn FnMut(Op, &OsStr, Meta) -> Meta>;

/// Called with the answer of [`Backend::named_streams`]; returns the answer
/// to pass on (no file system of Unix has named streams to stage).
type StreamsHook = Box<dyn FnMut(bool) -> bool>;

/// Called with the names a listing returns; returns the names to pass on:
/// a folder that stores a file under another spelling than the one by which
/// a look finds it (as a volume that ignores case does) is staged so on
/// every volume.
type ListHook = Box<dyn FnMut(Vec<OsString>) -> Vec<OsString>>;

/// A backend that wraps another and lets a test interfere.
struct Faulty<B> {
    /// The real backend.
    inner: B,
    /// The hook called before each operation.
    hook: RefCell<Hook>,
    /// The hook that may alter returned metadata.
    meta_hook: RefCell<MetaHook>,
    /// The hook that may alter the answer about named streams.
    streams_hook: RefCell<StreamsHook>,
    /// The hook that may alter the names a listing returns.
    list_hook: RefCell<ListHook>,
}

impl<B> Faulty<B> {
    /// Wraps `inner` with hooks that change nothing.
    fn new(inner: B) -> Self {
        Self {
            inner,
            hook: RefCell::new(Box::new(|_, _| None)),
            meta_hook: RefCell::new(Box::new(|_, _, meta| meta)),
            streams_hook: RefCell::new(Box::new(|named| named)),
            list_hook: RefCell::new(Box::new(|names| names)),
        }
    }

    /// Sets the hook that may alter the names a listing returns.
    fn listing(mut self, hook: impl FnMut(Vec<OsString>) -> Vec<OsString> + 'static) -> Self {
        self.list_hook = RefCell::new(Box::new(hook));
        self
    }

    /// Sets the hook that may alter the answer about named streams.
    fn streams(mut self, hook: impl FnMut(bool) -> bool + 'static) -> Self {
        self.streams_hook = RefCell::new(Box::new(hook));
        self
    }

    /// Sets the hook called before each operation.
    fn on(mut self, hook: impl FnMut(Op, &OsStr) -> Option<io::Error> + 'static) -> Self {
        self.hook = RefCell::new(Box::new(hook));
        self
    }

    /// Sets the hook that may alter returned metadata.
    fn meta(mut self, hook: impl FnMut(Op, &OsStr, Meta) -> Meta + 'static) -> Self {
        self.meta_hook = RefCell::new(Box::new(hook));
        self
    }

    /// Runs the hook for `op` on `name`, returning its error, if any.
    fn before(&self, op: Op, name: &OsStr) -> io::Result<()> {
        (self.hook.borrow_mut())(op, name).map_or(Ok(()), Err)
    }

    /// Passes metadata through the metadata hook.
    fn after(&self, op: Op, name: &OsStr, meta: Meta) -> Meta {
        (self.meta_hook.borrow_mut())(op, name, meta)
    }
}

impl<B: Backend> Backend for Faulty<B> {
    type Dir = B::Dir;

    fn pins_folders(&self) -> bool {
        self.inner.pins_folders()
    }

    fn open_dir(&self, path: &Path) -> io::Result<B::Dir> {
        self.before(Op::OpenDir, path.as_os_str())?;
        self.inner.open_dir(path)
    }

    fn open_dir_at(&self, dir: &B::Dir, name: &OsStr) -> io::Result<B::Dir> {
        self.before(Op::OpenDirAt, name)?;
        self.inner.open_dir_at(dir, name)
    }

    fn stat_at(&self, dir: &B::Dir, name: &OsStr) -> io::Result<Meta> {
        self.before(Op::StatAt, name)?;
        let meta = self.inner.stat_at(dir, name)?;
        Ok(self.after(Op::StatAt, name, meta))
    }

    fn stat_dir(&self, dir: &B::Dir) -> io::Result<Meta> {
        self.before(Op::StatDir, OsStr::new(""))?;
        let meta = self.inner.stat_dir(dir)?;
        Ok(self.after(Op::StatDir, OsStr::new(""), meta))
    }

    fn stat_path(&self, path: &Path) -> io::Result<Meta> {
        self.before(Op::StatPath, path.as_os_str())?;
        let meta = self.inner.stat_path(path)?;
        Ok(self.after(Op::StatPath, path.as_os_str(), meta))
    }

    fn dir_path(&self, dir: &B::Dir) -> Option<PathBuf> {
        self.before(Op::DirPath, OsStr::new("")).ok()?;
        self.inner.dir_path(dir)
    }

    fn list(&self, dir: &B::Dir) -> io::Result<Vec<OsString>> {
        self.before(Op::List, OsStr::new(""))?;
        let names = self.inner.list(dir)?;
        Ok((self.list_hook.borrow_mut())(names))
    }

    fn named_streams(&self, dir: &B::Dir) -> io::Result<bool> {
        self.before(Op::Streams, OsStr::new(""))?;
        let named = self.inner.named_streams(dir)?;
        Ok((self.streams_hook.borrow_mut())(named))
    }

    fn unlink_at(&self, dir: &B::Dir, name: &OsStr, expected: Identity) -> io::Result<()> {
        self.before(Op::Unlink, name)?;
        self.inner.unlink_at(dir, name, expected)
    }

    fn unlink_aged(
        &self,
        dir: &B::Dir,
        name: &OsStr,
        expected: Identity,
        newest: Option<SystemTime>,
    ) -> io::Result<()> {
        self.before(Op::Unlink, name)?;
        self.inner.unlink_aged(dir, name, expected, newest)
    }

    fn read_at(&self, dir: &B::Dir, name: &OsStr, offset: u64, len: usize) -> io::Result<Excerpt> {
        self.before(Op::Read, name)?;
        self.inner.read_at(dir, name, offset, len)
    }

    fn rmdir_at(&self, dir: &B::Dir, name: &OsStr, expected: Identity) -> io::Result<()> {
        self.before(Op::Rmdir, name)?;
        self.inner.rmdir_at(dir, name, expected)
    }

    fn check_writable(&self, dir: &B::Dir) -> io::Result<()> {
        self.before(Op::Writable, OsStr::new(""))?;
        self.inner.check_writable(dir)
    }

    fn check_deletable(&self, dir: &B::Dir, name: &OsStr) -> io::Result<()> {
        self.before(Op::Deletable, name)?;
        self.inner.check_deletable(dir, name)
    }

    fn check_deletable_bound(&self, dir: &B::Dir, name: &OsStr) -> io::Result<()> {
        self.before(Op::Deletable, name)?;
        self.inner.check_deletable_bound(dir, name)
    }

    fn effective_uid(&self) -> Option<u32> {
        self.inner.effective_uid()
    }
}

/// A backend that is `B` in everything but [`Backend::pins_folders`], which
/// it answers with `PINS`.
///
/// The walk keeps the folders it works in where it found them in one of two
/// ways, by what its backend can do: a backend that pins its folders needs
/// no look at the chain of folders, and any other has the walk look at the
/// chain before every deletion, relisting and removal (see `walk.rs`). Each
/// platform's own backends have one of the two (Unix and the path-based
/// backend look, Windows pins), so this wrapper runs every scenario through
/// the other one too, on every platform: claiming to pin on Unix and with
/// paths (where the walk then looks at nothing, and nothing pins: the
/// scenarios in which a folder moves are run without it), and claiming not
/// to on Windows (where the walk looks, while the backend pins anyway).
#[derive(Debug, Clone, Copy, Default)]
struct Claiming<B, const PINS: bool>(B);

impl<B: Backend, const PINS: bool> Backend for Claiming<B, PINS> {
    type Dir = B::Dir;

    fn pins_folders(&self) -> bool {
        PINS
    }

    fn open_dir(&self, path: &Path) -> io::Result<B::Dir> {
        self.0.open_dir(path)
    }

    fn open_dir_at(&self, dir: &B::Dir, name: &OsStr) -> io::Result<B::Dir> {
        self.0.open_dir_at(dir, name)
    }

    fn stat_at(&self, dir: &B::Dir, name: &OsStr) -> io::Result<Meta> {
        self.0.stat_at(dir, name)
    }

    fn stat_dir(&self, dir: &B::Dir) -> io::Result<Meta> {
        self.0.stat_dir(dir)
    }

    fn stat_path(&self, path: &Path) -> io::Result<Meta> {
        self.0.stat_path(path)
    }

    fn dir_path(&self, dir: &B::Dir) -> Option<PathBuf> {
        self.0.dir_path(dir)
    }

    fn list(&self, dir: &B::Dir) -> io::Result<Vec<OsString>> {
        self.0.list(dir)
    }

    fn named_streams(&self, dir: &B::Dir) -> io::Result<bool> {
        self.0.named_streams(dir)
    }

    fn unlink_at(&self, dir: &B::Dir, name: &OsStr, expected: Identity) -> io::Result<()> {
        self.0.unlink_at(dir, name, expected)
    }

    fn unlink_aged(
        &self,
        dir: &B::Dir,
        name: &OsStr,
        expected: Identity,
        newest: Option<SystemTime>,
    ) -> io::Result<()> {
        self.0.unlink_aged(dir, name, expected, newest)
    }

    fn read_at(&self, dir: &B::Dir, name: &OsStr, offset: u64, len: usize) -> io::Result<Excerpt> {
        self.0.read_at(dir, name, offset, len)
    }

    fn rmdir_at(&self, dir: &B::Dir, name: &OsStr, expected: Identity) -> io::Result<()> {
        self.0.rmdir_at(dir, name, expected)
    }

    fn check_writable(&self, dir: &B::Dir) -> io::Result<()> {
        self.0.check_writable(dir)
    }

    fn check_deletable(&self, dir: &B::Dir, name: &OsStr) -> io::Result<()> {
        self.0.check_deletable(dir, name)
    }

    fn check_deletable_bound(&self, dir: &B::Dir, name: &OsStr) -> io::Result<()> {
        self.0.check_deletable_bound(dir, name)
    }

    fn effective_uid(&self) -> Option<u32> {
        self.0.effective_uid()
    }
}

/// A temporary directory holding a tree `t` built from `spec`: a name
/// ending in `/` is a directory, `name -> target` a symbolic link (Unix),
/// anything else an empty file. Returns the guard and the path of `t`.
fn tree(spec: &[&str]) -> (tempfile::TempDir, PathBuf) {
    let guard = tempfile::tempdir().expect("a temporary directory");
    let root = guard.path().join("t");
    fs::create_dir(&root).expect("create the tree root");
    for item in spec {
        if let Some(directory) = item.strip_suffix('/') {
            fs::create_dir_all(root.join(directory)).expect("create a directory");
        } else if let Some((link, target)) = item.split_once(" -> ") {
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, root.join(link)).expect("create a link");
            #[cfg(not(unix))]
            let _ = (link, target);
        } else {
            fs::write(root.join(item), b"").expect("create a file");
        }
    }
    (guard, root)
}

/// Whether `backend` deletes a file judged by its age or by its content (a
/// `.tmp`, or a companion off macOS, whose deletion is bound to the file
/// as it was judged): one that pins its folders binds the deletion itself,
/// and any other needs the file's identity, at its judgement and at the
/// look before its unlink (`Walk::unchanged`). The path-based backend reads
/// none off Unix (the plain `PortableBackend` on Windows), and keeps every
/// such file, refused with [`UNIDENTIFIED`]: it fails closed.
fn deletes_bound<B: Backend>(backend: &B) -> bool {
    let probe = tempfile::tempdir().expect("a temporary directory");
    backend.pins_folders()
        || backend
            .stat_path(probe.path())
            .is_ok_and(|meta| meta.identity().known())
}

/// Whether `error` is a refusal, or a set of refusals, of files kept with
/// [`UNIDENTIFIED`] (see [`deletes_bound`]), a removal that stopped part-way
/// on one included.
fn unidentified(error: &JetsamError) -> bool {
    match error {
        JetsamError::Io { source, .. } => source.to_string() == UNIDENTIFIED,
        JetsamError::Incomplete { source, .. } => unidentified(source),
        JetsamError::IncompleteClean { failures, .. } => {
            !failures.is_empty() && failures.iter().all(unidentified)
        }
        _ => false,
    }
}

/// The judgement on macOS, where `.DS_Store` and `._NAME` are protected
/// (the judgement that the scenarios of 0.3.x were written for, run so on
/// every platform), with `options`, now.
fn mac(options: Options) -> Judge {
    Judge {
        options,
        host: Some(Platform::MacOs),
        now: SystemTime::now(),
        age_by: AgeBy::Modified,
    }
}

/// The judgement on every other platform, where `.DS_Store` and `._NAME`
/// are plain junk, with `options`, now.
fn elsewhere(options: Options) -> Judge {
    Judge {
        options,
        host: None,
        now: SystemTime::now(),
        age_by: AgeBy::Modified,
    }
}

/// The judgement on every other platform with `options`, eleven minutes
/// from now: every file made just before has passed the quiet period of a
/// `._NAME` read for its content (ten minutes: the owner's decision on
/// finding A2 of the hostile review of 0.4.0), so that the reading decides.
fn settled(options: Options) -> Judge {
    Judge {
        now: SystemTime::now() + std::time::Duration::from_secs(660),
        ..elsewhere(options)
    }
}

/// The judgement on macOS with `options`, `hours` hours from now: every
/// file made just before is that old (a file's change time cannot be set
/// back, so the clock is set forward instead).
fn later(options: Options, hours: u64) -> Judge {
    Judge {
        now: SystemTime::now() + std::time::Duration::from_secs(hours * 3_600),
        ..mac(options)
    }
}

/// Runs the removal of the tree at `path` through `backend`, recursive or
/// not, removing (`remove`) or checking only, nothing unsafe allowed, as on
/// macOS: the scenarios of 0.3.x, written before the options and the
/// platform rule, which they keep on every platform.
fn run<B: Backend>(
    backend: &B,
    path: &Path,
    recursive: bool,
    remove: bool,
) -> crate::error::Result<RemoveOutcome> {
    walk::run(
        backend,
        path,
        mac(Options::new().recursive(recursive)),
        remove,
    )
}

/// The counts as a pair, for brief assertions.
fn counts(outcome: RemoveOutcome) -> (usize, usize) {
    (outcome.directories_removed, outcome.files_removed)
}

/// An I/O error of the given kind.
fn error(kind: io::ErrorKind) -> io::Error {
    io::Error::from(kind)
}

/// Defines a test that runs a scenario against each backend of the
/// platform in turn: the path-based backend, and the handle-based backend
/// of Unix (`FdBackend`) or of Windows (`WindowsBackend`), each as it is
/// and claiming the other way of keeping its folders in place (see
/// [`Claiming`]).
macro_rules! both_backends {
    ($(#[$attribute:meta])* $test:ident => $scenario:ident) => {
        $(#[$attribute])*
        #[test]
        fn $test() {
            $scenario(PortableBackend);
            $scenario(Claiming::<_, true>(PortableBackend));
            #[cfg(unix)]
            $scenario(FdBackend);
            #[cfg(unix)]
            $scenario(Claiming::<_, true>(FdBackend));
            #[cfg(windows)]
            $scenario(WindowsBackend);
            #[cfg(windows)]
            $scenario(Claiming::<_, false>(WindowsBackend));
        }
    };
}

/// An empty directory is removed, recursively or not.
fn empty_directory<B: Backend>(backend: B) {
    for recursive in [false, true] {
        let (_guard, root) = tree(&[]);
        let outcome = run(&backend, &root, recursive, true).expect("removed");
        assert_eq!(counts(outcome), (1, 0));
        assert!(!root.exists());
    }
}
both_backends!(
    /// An empty directory is removed.
    empty_directory_is_removed => empty_directory
);

/// A directory of junk is removed, and the files are counted.
fn junk_only<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["a.temp", ".DS_Store", "Thumbs.db"]);
    assert_eq!(
        counts(run(&backend, &root, false, true).expect("removed")),
        (1, 3)
    );
    assert!(!root.exists());
}
both_backends!(
    /// A directory holding only junk files is removed.
    junk_only_directory_is_removed => junk_only
);

/// The unsafe option: a tree whose unsafe files are all overridable is
/// refused without it and removed with it, in both phases; a name that a
/// rule that is not overridable also matches refuses the tree with it,
/// naming that rule; an unsafe folder refuses it whatever the option says,
/// recursive or not; an overridable file counts as junk beside a describer
/// and as what a companion accompanies.
fn unsafe_option<B: Backend>(backend: B) {
    let plain = Options::new();
    let allowing = Options::new().allow_unsafe(true);
    let spec = [
        "report.bak",
        "notes.txt~",
        "deep/",
        "deep/old.bak",
        ".DS_Store",
    ];
    let (_guard, root) = tree(&spec);
    // Depth first, in bytewise order: the backup in "deep" is met first.
    assert!(matches!(
        walk::run(&backend, &root, mac(plain.recursive(true)), true),
        Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::Unsafe(rule) })
            if rule.key == "bak" && path == root.join("deep").join("old.bak")
    ));
    assert!(root.join("report.bak").exists(), "nothing removed");
    assert_eq!(
        counts(walk::run(&backend, &root, mac(allowing.recursive(true)), false).expect("checked")),
        (2, 4)
    );
    assert!(root.join("report.bak").exists(), "a check removes nothing");
    assert_eq!(
        counts(walk::run(&backend, &root, mac(allowing.recursive(true)), true).expect("removed")),
        (2, 4)
    );
    assert!(!root.exists());
    // Fail closed: an Emacs lock is not overridable, whatever else matches.
    let (_guard, root) = tree(&["report.bak", ".#report.bak"]);
    match walk::run(&backend, &root, mac(allowing), true) {
        Err(JetsamError::ContainsNonJunk {
            path,
            reason: NonJunkReason::Unsafe(rule),
        }) => {
            assert_eq!(path, root.join(".#report.bak"));
            assert_eq!(rule.key, ".#*");
            assert!(!rule.overridable);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(root.join("report.bak").exists(), "nothing removed");
    // Folders never: an unsafe folder refuses the tree with the option, in
    // any spelling, recursive or not.
    for recursive in [false, true] {
        for folder in [".Trashes/", ".trash/"] {
            let (_guard, root) = tree(&["report.bak", folder]);
            assert!(
                matches!(
                    walk::run(&backend, &root, mac(allowing.recursive(recursive)), true),
                    Err(JetsamError::ContainsNonJunk { reason: NonJunkReason::Unsafe(rule), .. })
                        if rule.kind == crate::data::RuleKind::Directory
                ),
                "{folder} {recursive}"
            );
            assert!(root.join("report.bak").exists(), "nothing removed");
        }
    }
    // Without recursion an ordinary subfolder still refuses the tree.
    let (_guard, root) = tree(&["report.bak", "sub/"]);
    assert!(matches!(
        walk::run(&backend, &root, mac(allowing), true),
        Err(JetsamError::ContainsNonJunk {
            reason: NonJunkReason::Subdirectory,
            ..
        })
    ));
}
both_backends!(
    /// The unsafe option removes overridable files, and nothing else that
    /// is unsafe.
    the_unsafe_option_removes_overridable_files_only => unsafe_option
);

/// The platform rule in a removal: a tree of a `.DS_Store`, companions and
/// junk is removed alike on macOS and elsewhere (off macOS the two are
/// ordinary junk, taken with the ordinary entries); a describer folder is
/// protected everywhere; whatever is not junk refuses the tree on both. On
/// macOS the describer waits for a fresh look at its folder (one listing
/// more than elsewhere), and elsewhere it does not. The companions here go
/// by their names (`a.temp` goes before `._a.temp`, and `._gone` has no
/// file), so their deletion is not bound to their times, and a backend that
/// reads no identity (the path-based one on Windows) removes the tree too
/// (the second hostile review of 0.4.0: off macOS every companion was
/// bound, and such a backend refused the orphans).
fn platforms<B: Backend + Copy>(backend: B) {
    for judge in [mac(Options::new()), elsewhere(Options::new())] {
        let (_guard, root) = tree(&[".DS_Store", "._a.temp", "a.temp", "._gone"]);
        let removed = walk::run(&backend, &root, judge, true);
        assert_eq!(counts(removed.expect("removed")), (1, 4), "{judge:?}");
        let (_guard, root) = tree(&[".DS_Store", "keep.txt"]);
        assert!(matches!(
            walk::run(&backend, &root, judge, true),
            Err(JetsamError::ContainsNonJunk {
                reason: NonJunkReason::Unlisted,
                ..
            })
        ));
        assert!(root.join(".DS_Store").exists(), "nothing removed");
    }
    // The listings of a removal: the target's first listing in each phase,
    // and on macOS one more, before the describer goes.
    let listings = |judge: Judge| {
        let (_guard, root) = tree(&[".DS_Store", "a.temp"]);
        let seen = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = std::rc::Rc::clone(&seen);
        let faulty = Faulty::new(backend).on(move |op, _| {
            if op == Op::List {
                count.set(count.get() + 1);
            }
            None
        });
        walk::run(&faulty, &root, judge, true).expect("removed");
        seen.get()
    };
    assert_eq!(
        listings(mac(Options::new())),
        listings(elsewhere(Options::new())) + 1
    );
}
both_backends!(
    /// `.DS_Store` and `._NAME` are protected on macOS alone, in a removal
    /// as everywhere, and the removal of a tree of junk is the same on both.
    the_platform_rule_holds_in_a_removal => platforms
);

/// Files judged by their age in a removal: a tree of .tmp files is refused
/// while they are young, removed once they are older than 720 hours, or 48
/// with the unsafe option, in both phases; an Office owner file of the
/// same extension refuses it at any age; a .tmp whose status, read just
/// before its deletion, is young again (staged here through the metadata
/// hook) stops the removal; the removal deletes an aged file through
/// `unlink_aged` and any other through `unlink_at` (a backend that cannot
/// bind a deletion keeps the aged files: see [`deletes_bound`]).
fn ages<B: Backend + Copy>(backend: B) {
    let plain = Options::new();
    let allowing = plain.allow_unsafe(true);
    let spec = ["setup.tmp", "sub/", "sub/~WRD0001.TMP", "a.temp"];
    for (judge, expected) in [
        (later(plain, 1), false),
        (later(plain, 721), true),
        (later(allowing, 47), false),
        (later(allowing, 49), true),
    ] {
        let (_guard, root) = tree(&spec);
        let checked = walk::run(
            &backend,
            &root,
            Judge {
                options: judge.options.recursive(true),
                ..judge
            },
            false,
        );
        assert_eq!(checked.is_ok(), expected, "{judge:?}: {checked:?}");
        if !expected {
            assert!(matches!(
                checked,
                Err(JetsamError::ContainsNonJunk { reason: NonJunkReason::Unsafe(rule), .. }) if rule.key == "tmp"
            ));
            continue;
        }
        let removed = walk::run(
            &backend,
            &root,
            Judge {
                options: judge.options.recursive(true),
                ..judge
            },
            true,
        );
        if !deletes_bound(&backend) {
            assert!(removed.as_ref().is_err_and(unidentified), "{removed:?}");
            assert!(root.join("setup.tmp").exists());
            continue;
        }
        assert_eq!(counts(removed.expect("removed")), (2, 3), "{judge:?}");
        assert!(!root.exists());
    }
    // An Office owner file refuses the tree at any age.
    let (_guard, root) = tree(&["~$report.tmp"]);
    assert!(matches!(
        walk::run(&backend, &root, later(allowing, 10_000), true),
        Err(JetsamError::ContainsNonJunk { reason: NonJunkReason::Unsafe(rule), .. }) if rule.key == "~$*"
    ));
    // Young again at the moment of its deletion: the status that the walk
    // reads in the removal says the file was just modified (a time later
    // than the judgement's now: its age is that of its last modification,
    // the owner's decision 15), so it is refused, and the removal stops
    // part-way with what it removed.
    let (_guard, root) = tree(&["a.temp", "b.tmp"]);
    let judge = later(plain, 721);
    let renewed = judge.now + std::time::Duration::from_secs(1);
    let removals = std::rc::Rc::new(std::cell::Cell::new(0));
    let seen = std::rc::Rc::clone(&removals);
    let faulty = Faulty::new(backend)
        .meta(move |op, name, mut meta| {
            if op == Op::StatAt && name == OsStr::new("b.tmp") && seen.get() > 0 {
                meta.modified = Some(renewed);
                meta.newest = Some(renewed);
            }
            meta
        })
        .on({
            let seen = std::rc::Rc::clone(&removals);
            move |op, _| {
                if op == Op::Unlink {
                    seen.set(seen.get() + 1);
                }
                None
            }
        });
    match walk::run(&faulty, &root, judge, true) {
        Err(JetsamError::Incomplete { removed, source }) => {
            assert_eq!(counts(removed), (0, 1));
            assert!(matches!(
                *source,
                JetsamError::ContainsNonJunk { reason: NonJunkReason::Unsafe(rule), .. } if rule.key == "tmp"
            ));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(root.join("b.tmp").exists(), "a young .tmp stays");
}
/// The owner's decision 15 in a removal and a cleaning: a file's age is
/// that of its last modification (staged through the metadata hook: an old
/// modification, the other times just now), and where the list of reboot
/// operations of Windows cannot be read the newest of its times decides
/// instead; a file on that list (here injected, by its identity) is never
/// junk, whatever its name or age: the removal refuses it, in both phases,
/// and the cleaning keeps it.
fn modified_and_listed<B: Backend + Copy>(backend: B) {
    let plain = Options::new();
    let judge = mac(plain);
    let long_ago = judge.now - std::time::Duration::from_secs(1_000 * 3_600);
    let aged = Faulty::new(backend).meta(move |op, name, mut meta| {
        if op == Op::StatAt && name == OsStr::new("b.tmp") {
            meta.modified = Some(long_ago);
        }
        meta
    });
    let (_guard, root) = tree(&["b.tmp"]);
    assert!(matches!(
        walk::run_listed(&aged, &root, judge.reckoning(AgeBy::Newest), false, Pending::none()),
        Err(JetsamError::ContainsNonJunk { reason: NonJunkReason::Unsafe(rule), .. }) if rule.key == "tmp"
    ));
    assert_eq!(
        counts(walk::run_listed(&aged, &root, judge, false, Pending::none()).expect("checked")),
        (1, 1)
    );
    // Listed for the next restart, as the system lists it: never junk, on
    // every backend (by its identity where the backend knows identities,
    // and by its final path everywhere).
    for remove in [false, true] {
        let (_guard, root) = tree(&["a.temp"]);
        let pending = listing(&backend, &root.join("a.temp"));
        let refused = walk::run_listed(&backend, &root, judge, remove, pending.clone());
        assert!(
            matches!(&refused, Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::PendingReboot }) if path == &root.join("a.temp")),
            "{refused:?}"
        );
        let cleaned = crate::remove_empty::clean::run_below(
            &backend,
            &root,
            &walk::resolve(&root).expect("resolved"),
            mac(plain.recursive(true)),
            remove,
            pending,
        );
        assert_eq!(
            cleaned.expect("cleaned"),
            crate::clean::CleanOutcome::default()
        );
        assert!(root.join("a.temp").exists());
    }
    // The list decides before the name does, as in the classification: a
    // listed file whose name is unsafe, or matches no rule, is refused for
    // the list, not for its name; not listed, for its name.
    for (name, unlisted) in [("report.bak", "unsafe"), ("notes.txt", "unlisted")] {
        let (_guard, root) = tree(&[name]);
        let alone = walk::run_listed(&backend, &root, judge, false, Pending::none());
        assert!(
            matches!(
                (&alone, unlisted),
                (
                    Err(JetsamError::ContainsNonJunk {
                        reason: NonJunkReason::Unsafe(_),
                        ..
                    }),
                    "unsafe"
                ) | (
                    Err(JetsamError::ContainsNonJunk {
                        reason: NonJunkReason::Unlisted,
                        ..
                    }),
                    "unlisted"
                )
            ),
            "{alone:?}"
        );
        let pending = listing(&backend, &root.join(name));
        for remove in [false, true] {
            let refused = walk::run_listed(&backend, &root, judge, remove, pending.clone());
            assert!(
                matches!(
                    &refused,
                    Err(JetsamError::ContainsNonJunk {
                        reason: NonJunkReason::PendingReboot,
                        ..
                    })
                ),
                "{name}: {refused:?}"
            );
        }
        assert!(root.join(name).exists());
    }
}
/// Where the list of reboot operations cannot be read, the unsafe option is
/// suspended (the decisions on the review of 2nd December 2026): a removal
/// with the option refuses an overridable file for that reason, in both
/// phases, and removes the tree once the option applies again; a cleaning
/// with the option keeps the file and says that the option was suspended,
/// and one without the option says nothing of it.
fn unsafe_suspended<B: Backend + Copy>(backend: B) {
    let allowing = mac(Options::new().allow_unsafe(true));
    let suspended = allowing.reckoning(AgeBy::Newest);
    let (_guard, root) = tree(&["notes.bak", "a.temp"]);
    for remove in [false, true] {
        let refused = walk::run_listed(&backend, &root, suspended, remove, Pending::none());
        assert!(
            matches!(&refused, Err(JetsamError::ContainsNonJunk { reason: NonJunkReason::UnsafeSuspended(rule), .. }) if rule.key == "bak"),
            "{refused:?}"
        );
    }
    assert!(root.join("notes.bak").exists() && root.join("a.temp").exists());
    for remove in [false, true] {
        let cleaned = crate::remove_empty::clean::run_below(
            &backend,
            &root,
            &walk::resolve(&root).expect("resolved"),
            suspended,
            remove,
            Pending::none(),
        )
        .expect("cleaned");
        assert_eq!(cleaned.removed, [root.join("a.temp")]);
        assert!(cleaned.unsafe_suspended);
    }
    assert!(root.join("notes.bak").exists());
    let plain = crate::remove_empty::clean::run_below(
        &backend,
        &root,
        &walk::resolve(&root).expect("resolved"),
        mac(Options::new()).reckoning(AgeBy::Newest),
        false,
        Pending::none(),
    )
    .expect("checked");
    assert!(!plain.unsafe_suspended, "the option was not given");
    assert_eq!(
        counts(
            walk::run_listed(&backend, &root, allowing, true, Pending::none()).expect("removed")
        ),
        (1, 1)
    );
}
both_backends!(
    /// The unsafe option is suspended while the list cannot be read.
    unsafe_options_are_suspended_while_the_list_cannot_be_read => unsafe_suspended
);

/// A folder on the list of reboot operations holds every file inside it,
/// at any depth (review finding F11): a removal refuses the first such
/// file, in both phases, and a cleaning keeps them all and removes the
/// rest, on every backend.
fn listed_folders<B: Backend + Copy>(backend: B) {
    let (_guard, root) = tree(&[
        "a.temp",
        "staged/",
        "staged/b.temp",
        "staged/deep/",
        "staged/deep/c.temp",
    ]);
    let folder = fs::canonicalize(root.join("staged")).expect("its final path");
    let units: Vec<u16> = folder.to_string_lossy().encode_utf16().collect();
    let pending = Pending::examined(
        &[units],
        |_| Err(io::Error::from(io::ErrorKind::NotFound)),
        |_| None,
    );
    for remove in [false, true] {
        let refused = walk::run_listed(
            &backend,
            &root,
            mac(Options::new().recursive(true)),
            remove,
            pending.clone(),
        );
        assert!(
            matches!(
                &refused,
                Err(JetsamError::ContainsNonJunk {
                    reason: NonJunkReason::PendingReboot,
                    ..
                })
            ),
            "{refused:?}"
        );
    }
    let cleaned = crate::remove_empty::clean::run_below(
        &backend,
        &root,
        &walk::resolve(&root).expect("resolved"),
        mac(Options::new().recursive(true)),
        true,
        pending,
    )
    .expect("cleaned");
    assert_eq!(cleaned.removed, [root.join("a.temp")]);
    assert!(root.join("staged/b.temp").exists() && root.join("staged/deep/c.temp").exists());
}
both_backends!(
    /// Listed folders hold their contents.
    listed_folders_hold_their_contents => listed_folders
);

/// A folder on the list of reboot operations is never removed (review 2,
/// item 5): an empty listed folder inside a tree refuses a recursive
/// removal, in both phases, and so does an empty listed target; nothing is
/// removed.
fn listed_folders_never_go<B: Backend + Copy>(backend: B) {
    let judge = mac(Options::new().recursive(true));
    let (_guard, root) = tree(&["a.temp", "staged/"]);
    let pending = listing(&backend, &root.join("staged"));
    for remove in [false, true] {
        let refused = walk::run_listed(&backend, &root, judge, remove, pending.clone());
        assert!(
            matches!(&refused, Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::PendingReboot }) if path == &root.join("staged")),
            "{refused:?}"
        );
    }
    assert!(root.join("staged").is_dir() && root.join("a.temp").exists());
    let (_guard, root) = tree(&[]);
    let pending = listing(&backend, &root);
    for remove in [false, true] {
        let refused = walk::run_listed(&backend, &root, judge, remove, pending.clone());
        assert!(
            matches!(&refused, Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::PendingReboot }) if path == &root),
            "{refused:?}"
        );
    }
    assert!(root.is_dir());
}
both_backends!(
    /// Listed folders, empty, are never removed.
    listed_folders_are_never_removed => listed_folders_never_go
);

/// The entry of the list of reboot operations that names `path` as the
/// system writes it: on Windows its NT path, `\??\` before the full Win32
/// path with every separator a backslash (`MoveFileEx` writes it so, through
/// `RtlDosPathNameToNtPathName_U`, which turns each `/` into `\`; in an NT
/// path a `/` is no separator, and the session manager would act on no file
/// so named), short names such as `RUNNER~1` left as they are; elsewhere,
/// where no system has the list and the tests stage one, its path. A path
/// that a test joins with `/` (`root.join("__pycache__/setup.dll")`) is
/// written so too, its components joined anew.
fn entry_naming(path: &Path) -> Vec<u16> {
    let prefix = if cfg!(windows) { r"\??\" } else { "" };
    let written: PathBuf = path.components().collect();
    prefix
        .encode_utf16()
        .chain(written.to_string_lossy().encode_utf16())
        .collect()
}

/// The tests' entries of the list are written as the system writes them: on
/// Windows no `/` is left in them, which in an NT path is no separator (the
/// tests of the second hostile review of 0.4.0 listed
/// `__pycache__/setup.dll` so, and on Windows named no file).
#[test]
fn entries_are_written_as_the_system_writes_them() {
    let joined = Path::new("t").join("__pycache__/setup.dll");
    let written = String::from_utf16(&entry_naming(&joined)).expect("text");
    if cfg!(windows) {
        assert_eq!(written, r"\??\t\__pycache__\setup.dll");
    } else {
        assert_eq!(written, "t/__pycache__/setup.dll");
    }
}

/// The list of reboot operations naming `file` as the system would (see
/// [`entry_naming`]), each entry examined through `backend` and resolved
/// to its final path, as `crate::pending::prepare` does.
fn listing<B: Backend>(backend: &B, file: &Path) -> Pending {
    let units = entry_naming(file);
    Pending::resolved(
        &[units],
        |path| backend.stat_path(path).ok().map(|meta| meta.identity()),
        |path| fs::canonicalize(path).ok(),
    )
}

/// The list naming `file` by its path alone (as `listing` does, but neither
/// examined nor resolved): a backend must find it by the final path of the
/// file, read back from its folder's handle or made canonical.
fn listing_by_path(file: &Path) -> Pending {
    let final_path = fs::canonicalize(file).expect("a final path");
    let units: Vec<u16> = final_path.to_string_lossy().encode_utf16().collect();
    Pending::of(&[units], |_| None)
}

/// A file on the reboot list found by its final path, read back from its
/// folder's handle (the list's spelling of it, its identity not examined):
/// refused by a removal, kept by a cleaning.
fn listed_by_path<B: Backend + Copy>(backend: B) {
    let (_guard, root) = tree(&["a.temp", "b.temp"]);
    let pending = listing_by_path(&root.join("a.temp"));
    assert!(matches!(
        walk::run_listed(&backend, &root, mac(Options::new()), false, pending.clone()),
        Err(JetsamError::ContainsNonJunk {
            reason: NonJunkReason::PendingReboot,
            ..
        })
    ));
    let cleaned = crate::remove_empty::clean::run_below(
        &backend,
        &root,
        &walk::resolve(&root).expect("resolved"),
        mac(Options::new()),
        true,
        pending,
    )
    .expect("cleaned");
    assert_eq!(cleaned.removed, [root.join("b.temp")]);
    assert!(root.join("a.temp").exists());
    // A backend whose statuses give no identity, and that reads no path
    // back from a folder (as the path-based one on Windows): the walk finds
    // the file by its canonical path all the same, and keeps it.
    let (_guard, root) = tree(&["a.temp"]);
    let blind = Faulty::new(backend)
        .on(|op, _| (op == Op::DirPath).then(|| error(io::ErrorKind::Other)))
        .meta(|_, _, mut meta| {
            meta.inode = None;
            meta
        });
    let pending = listing_by_path(&root.join("a.temp"));
    assert!(matches!(
        walk::run_listed(&blind, &root, mac(Options::new()), false, pending),
        Err(JetsamError::ContainsNonJunk {
            reason: NonJunkReason::PendingReboot,
            ..
        })
    ));
}
both_backends!(
    /// Files on the reboot list are found by their final paths too.
    listed_files_are_found_by_their_final_paths => listed_by_path
);

/// In a cleaning a file on the reboot list stays, and so do what describes
/// it: its companion, and the describer of its folder (on macOS, where both
/// are protected), though the file's name is junk.
fn listed_keep_their_metadata<B: Backend + Copy>(backend: B) {
    let (_guard, root) = tree(&["x.temp", "._x.temp", ".DS_Store", "a.temp"]);
    let pending = listing(&backend, &root.join("x.temp"));
    let cleaned = crate::remove_empty::clean::run_below(
        &backend,
        &root,
        &walk::resolve(&root).expect("resolved"),
        mac(Options::new()),
        true,
        pending,
    )
    .expect("cleaned");
    assert_eq!(cleaned.removed, [root.join("a.temp")]);
    for kept in ["x.temp", "._x.temp", ".DS_Store"] {
        assert!(root.join(kept).exists(), "{kept}");
    }
}
both_backends!(
    /// A listed file keeps its companion and its folder's describer.
    listed_files_keep_their_companions_and_describers => listed_keep_their_metadata
);

both_backends!(
    /// Ages by the modification time, the fallback, and the reboot list.
    ages_are_modifications_and_listed_files_stay => modified_and_listed
);

both_backends!(
    /// .tmp files are judged by their age in a removal, in both phases.
    tmp_files_are_removed_by_their_age => ages
);

/// Checking counts what would be removed and changes nothing.
fn check_only<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["a/", "a/x.temp", "b.temp"]);
    assert_eq!(
        counts(run(&backend, &root, true, false).expect("checked")),
        (2, 2)
    );
    assert!(root.join("a/x.temp").exists() && root.join("b.temp").exists());
}
both_backends!(
    /// A check changes nothing.
    checking_changes_nothing => check_only
);

/// A file that is not junk, or junk that is not safe, blocks the removal
/// and nothing is removed.
fn refusals<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["a.temp", "keep.py"]);
    match run(&backend, &root, false, true) {
        Err(JetsamError::ContainsNonJunk {
            path,
            reason: NonJunkReason::Unlisted,
        }) => {
            assert_eq!(path, root.join("keep.py"));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(root.join("a.temp").exists(), "nothing may be removed");
    let (_guard, root) = tree(&["Cargo.lock"]);
    assert!(matches!(
        run(&backend, &root, false, true),
        Err(JetsamError::ContainsNonJunk { reason: NonJunkReason::Unsafe(rule), .. }) if rule.key == "lock"
    ));
}
both_backends!(
    /// Non-junk and unsafe files block the removal.
    non_junk_blocks_removal => refusals
);

/// Without recursion, any subdirectory, even an empty one, blocks.
fn subdirectories<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["empty/"]);
    assert!(matches!(
        run(&backend, &root, false, true),
        Err(JetsamError::ContainsNonJunk {
            reason: NonJunkReason::Subdirectory,
            ..
        })
    ));
    assert!(root.join("empty").exists());
}
both_backends!(
    /// A subdirectory blocks a removal that is not recursive.
    subdirectories_block_flat_removal => subdirectories
);

/// A nested tree of junk is removed entirely.
fn nested<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["a/", "a/b/", "a/b/x.temp", "a/.DS_Store", "c.temp", "d/"]);
    assert_eq!(
        counts(run(&backend, &root, true, true).expect("removed")),
        (4, 3)
    );
    assert!(!root.exists());
}
both_backends!(
    /// A nested tree of junk is removed.
    nested_junk_is_removed => nested
);

/// The first offending entry is reported in bytewise, depth-first order,
/// and nothing anywhere in the tree is removed.
fn deep_refusal<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["a/", "a/z.py", "a/y.temp", "b.py", ".DS_Store"]);
    match run(&backend, &root, true, true) {
        Err(JetsamError::ContainsNonJunk { path, .. }) => {
            assert_eq!(path, root.join("a").join("z.py"));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(root.join(".DS_Store").exists() && root.join("a/y.temp").exists());
}
both_backends!(
    /// A deep refusal names the first offending entry and removes nothing.
    deep_refusal_removes_nothing => deep_refusal
);

/// The path must name a directory.
fn bad_targets<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["file.temp"]);
    assert!(matches!(
        run(&backend, &root.join("file.temp"), false, true),
        Err(JetsamError::NotADirectory {
            kind: FileKind::RegularFile,
            ..
        })
    ));
    assert!(matches!(
        run(&backend, &root.join("missing"), false, true),
        Err(JetsamError::NotFound(_))
    ));
    assert!(matches!(
        run(&backend, &root.join("missing").join("deeper"), false, true),
        Err(JetsamError::NotFound(_))
    ));
    assert!(matches!(
        run(
            &backend,
            &root.join("file.temp").join("deeper"),
            false,
            true
        ),
        Err(JetsamError::NotFound(_))
    ));
}
both_backends!(
    /// Missing paths and files are refused.
    targets_must_be_directories => bad_targets
);

/// A path ending in ".." removes the directory it names.
fn dot_dot<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["x/", "x/a.temp"]);
    let outcome = run(&backend, &root.join("x").join(".."), true, true).expect("removed");
    assert_eq!(counts(outcome), (2, 1));
    assert!(!root.exists());
}
both_backends!(
    /// A path ending in ".." is resolved first.
    dot_dot_paths_are_resolved => dot_dot
);

/// A tree deeper than any recursion would comfortably handle.
fn deep_tree<B: Backend>(backend: B) {
    let (_guard, root) = tree(&[]);
    let mut path = root.clone();
    // Sixty-four nested levels, each with one junk file: deep enough to show
    // the explicit stack at work without straining the open-file limit.
    for _ in 0..64 {
        path.push("d");
        fs::create_dir(&path).expect("create a level");
        fs::write(path.join("x.temp"), b"").expect("create a file");
    }
    assert_eq!(
        counts(run(&backend, &root, true, true).expect("removed")),
        (65, 64)
    );
}
both_backends!(
    /// A deep tree is removed level by level.
    deep_trees_are_removed => deep_tree
);

/// Entries that vanish between listing and examination are skipped.
fn vanishing<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["a.temp", "gone.temp", "sub/"]);
    let (file, dir) = (root.join("gone.temp"), root.join("sub"));
    let backend = Faulty::new(backend).on(move |op, name| {
        // Another process removes gone.temp, and then sub, just before this
        // process looks at them: both must be skipped, not reported.
        if op == Op::StatAt && name == "gone.temp" {
            let _ = fs::remove_file(&file);
        }
        if op == Op::OpenDirAt && name == "sub" {
            let _ = fs::remove_dir(&dir);
        }
        None
    });
    assert_eq!(
        counts(run(&backend, &root, true, true).expect("removed")),
        (1, 1)
    );
}
both_backends!(
    /// Entries that vanish are skipped.
    vanished_entries_are_skipped => vanishing
);

/// Files and directories removed by someone else during the removal are
/// not counted and do not stop it.
fn removed_meanwhile<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["a.temp", "b.temp"]);
    let (file, top) = (root.join("b.temp"), root.clone());
    let backend = Faulty::new(backend).on(move |op, name| {
        // Another process removes b.temp, and then the target itself, just before
        // this process does: neither is counted, and neither is an error.
        if op == Op::Unlink && name == "b.temp" {
            let _ = fs::remove_file(&file);
        }
        if op == Op::Rmdir && name == "t" {
            let _ = fs::remove_dir(&top);
        }
        None
    });
    assert_eq!(
        counts(run(&backend, &root, false, true).expect("finished")),
        (0, 1)
    );
}
both_backends!(
    /// Removals by someone else are tolerated.
    removals_by_others_are_tolerated => removed_meanwhile
);

/// Junk that appears just before a directory is removed is removed too;
/// anything else that appears stops the removal.
fn appearing<B: Backend>(backend: B) {
    // Junk appears: the directory is listed again and the newcomer removed.
    let (_guard, root) = tree(&["a.temp"]);
    let newcomer = root.join(".DS_Store");
    let mut staged = false;
    let racing = Faulty::new(backend).on(move |op, name| {
        if op == Op::Rmdir && name == "t" && !staged {
            staged = true;
            fs::write(&newcomer, b"").expect("stage a newcomer");
        }
        None
    });
    assert_eq!(
        counts(run(&racing, &root, false, true).expect("removed")),
        (1, 2)
    );

    // A file that is not junk appears after junk was removed.
    let (_guard, root) = tree(&["a.temp"]);
    let newcomer = root.join("new.py");
    let racing = Faulty::new(racing.inner).on(move |op, name| {
        if op == Op::Rmdir && name == "t" {
            fs::write(&newcomer, b"").expect("stage a newcomer");
        }
        None
    });
    match run(&racing, &root, false, true) {
        Err(JetsamError::Incomplete { removed, source }) => {
            assert_eq!(counts(removed), (0, 1));
            assert!(matches!(*source, JetsamError::ContainsNonJunk { .. }));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(root.join("new.py").exists());

    // The same, when nothing had been removed: a plain refusal.
    let (_guard, root) = tree(&[]);
    let newcomer = root.join("new.py");
    let racing = Faulty::new(racing.inner).on(move |op, name| {
        if op == Op::Rmdir && name == "t" {
            fs::write(&newcomer, b"").expect("stage a newcomer");
        }
        None
    });
    assert!(matches!(
        run(&racing, &root, false, true),
        Err(JetsamError::ContainsNonJunk { .. })
    ));
}
both_backends!(
    /// Newcomers are removed if junk and stop the removal if not.
    newcomers_are_handled => appearing
);

/// A directory that stays not empty is given up after a bounded number of
/// attempts; a failure to list it again is reported.
fn stubborn<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["a.temp"]);
    let attempts = std::rc::Rc::new(std::cell::Cell::new(0_usize));
    let counter = std::rc::Rc::clone(&attempts);
    let backend = Faulty::new(backend).on(move |op, _| {
        if op == Op::Rmdir {
            counter.set(counter.get() + 1);
            return Some(error(io::ErrorKind::DirectoryNotEmpty));
        }
        None
    });
    match run(&backend, &root, false, true) {
        Err(JetsamError::Incomplete { removed, source }) => {
            assert_eq!(counts(removed), (0, 1));
            assert!(
                matches!(*source, JetsamError::Io { ref source, .. } if source.kind() == io::ErrorKind::DirectoryNotEmpty)
            );
        }
        other => panic!("unexpected {other:?}"),
    }
    // The first attempt, then one after each of the bounded relists.
    assert_eq!(attempts.get(), usize::from(MAX_RELISTS) + 1);

    let (_guard, root) = tree(&[]);
    // rmdir always reports "not empty" (EEXIST, as some systems do); the
    // relisting that follows (the third listing in all) then fails, which
    // must surface as an I/O error.
    let mut lists = 0;
    let backend = Faulty::new(backend.inner).on(move |op, _| match op {
        Op::Rmdir => Some(error(io::ErrorKind::AlreadyExists)),
        Op::List => {
            lists += 1;
            // Phase 1 and phase 2 each list the root once; the relist fails.
            (lists == 3).then(|| error(io::ErrorKind::PermissionDenied))
        }
        _ => None,
    });
    assert!(matches!(
        run(&backend, &root, false, true),
        Err(JetsamError::Io { .. })
    ));
}
both_backends!(
    /// Persistently non-empty directories are given up.
    persistent_non_empty_directories_give_up => stubborn
);

/// Failures of each operation are reported with the path concerned, as
/// plain errors before anything is removed and as incomplete removals
/// after.
#[allow(clippy::too_many_lines)] // One table of injected failures.
fn failures<B: Backend + Copy>(backend: B) {
    /// Injects `kind` into the `nth` (from 1) call of `target` on `name`
    /// (any name when empty).
    fn inject<B: Backend>(
        backend: B,
        target: Op,
        wanted: &'static str,
        nth: usize,
        kind: io::ErrorKind,
    ) -> Faulty<B> {
        let mut seen = 0;
        Faulty::new(backend).on(move |op, name| {
            if op == target && (wanted.is_empty() || name == wanted) {
                seen += 1;
                if seen == nth {
                    return Some(error(kind));
                }
            }
            None
        })
    }
    let denied = io::ErrorKind::PermissionDenied;

    // Phase 1 failures: plain I/O errors naming the entry; nothing removed.
    // Each row: the operation, the name it concerns (empty for any), which
    // call of it fails (counting from 1), and the entry the error must name
    // ("" for the target itself, ".." for its parent). The call order of
    // phase 1 is fixed: the parent is checked for writing, the target is
    // listed and checked, then its entries are taken in byte order.
    for (op, name, nth, expected) in [
        (Op::StatAt, "a.temp", 1, "a.temp"),
        (Op::OpenDirAt, "sub", 1, "sub"),
        (Op::List, "", 2, "sub"),
        (Op::List, "", 1, ""),
        // The first writability check is the parent's (it must allow the target
        // itself to be removed); the second is the target's, the third sub's.
        (Op::Writable, "", 1, ".."),
        (Op::Writable, "", 2, ""),
        (Op::Writable, "", 3, "sub"),
    ] {
        let (_guard, root) = tree(&["a.temp", "sub/", "sub/b.temp"]);
        match run(&inject(backend, op, name, nth, denied), &root, true, true) {
            Err(JetsamError::Io { path, source }) => {
                assert_eq!(source.kind(), denied);
                let expected_path = match expected {
                    "" => root.clone(),
                    ".." => root.parent().expect("a parent").to_path_buf(),
                    entry => root.join(entry),
                };
                assert_eq!(path, expected_path, "{op:?} {name:?} #{nth}");
            }
            other => panic!("{op:?} {name:?} #{nth}: unexpected {other:?}"),
        }
        assert!(
            root.join("sub/b.temp").exists(),
            "{op:?}: nothing may be removed"
        );
    }

    // The parent, the target and phase 2's reopening of the target.
    for (op, name, nth) in [
        // The parent cannot be opened or read; the target cannot be read or
        // opened (the first open is phase 1's, the second phase 2's, after the
        // whole tree was checked); the reopened target cannot be read.
        (Op::OpenDir, "", 1),
        (Op::StatDir, "", 1),
        (Op::StatAt, "t", 1),
        (Op::OpenDirAt, "t", 1),
        (Op::OpenDirAt, "t", 2),
        (Op::StatDir, "", 2),
    ] {
        let (_guard, root) = tree(&["a.temp"]);
        let result = run(&inject(backend, op, name, nth, denied), &root, false, true);
        assert!(
            matches!(result, Err(JetsamError::Io { .. })),
            "{op:?} #{nth}: {result:?}"
        );
        assert!(root.join("a.temp").exists());
    }
    let (_guard, root) = tree(&["a.temp"]);
    let result = run(
        &inject(backend, Op::OpenDirAt, "t", 2, io::ErrorKind::NotFound),
        &root,
        false,
        true,
    );
    assert!(
        matches!(result, Err(JetsamError::NotFound(_))),
        "{result:?}"
    );

    // Phase 2 failures before anything is removed are plain errors...
    let (_guard, root) = tree(&["a.temp", "b.temp"]);
    let result = run(
        &inject(backend, Op::Unlink, "a.temp", 1, denied),
        &root,
        false,
        true,
    );
    assert!(matches!(result, Err(JetsamError::Io { .. })), "{result:?}");
    // ...and after, incomplete removals.
    for (op, name) in [
        (Op::Unlink, "b.temp"),
        (Op::Rmdir, "t"),
        (Op::StatAt, "b.temp"),
    ] {
        let (_guard, root) = tree(&["a.temp", "b.temp"]);
        let nth = if op == Op::StatAt { 2 } else { 1 };
        match run(&inject(backend, op, name, nth, denied), &root, false, true) {
            Err(JetsamError::Incomplete { removed, .. }) => assert!(removed.files_removed >= 1),
            other => panic!("{op:?}: unexpected {other:?}"),
        }
    }
    // A subdirectory that fails to open or list in phase 2.
    // The second opening of sub, and the fourth listing (phase 1 lists the
    // target and sub, phase 2 the target and then sub), fail after a.temp,
    // which sorts first, has already been removed: hence Incomplete.
    for (op, name, nth) in [(Op::OpenDirAt, "sub", 2), (Op::List, "", 4)] {
        let (_guard, root) = tree(&["a.temp", "sub/", "sub/b.temp"]);
        let result = run(&inject(backend, op, name, nth, denied), &root, true, true);
        assert!(
            matches!(result, Err(JetsamError::Incomplete { .. })),
            "{op:?}: {result:?}"
        );
    }
}
both_backends!(
    /// Injected failures are reported precisely.
    injected_failures_are_reported => failures
);

/// Metadata that an ordinary user cannot stage: mount points, flags,
/// sticky directories and unusual kinds.
fn staged_metadata<B: Backend + Copy>(backend: B) {
    /// Alters the metadata of `wanted` returned by `target` with `change`.
    fn alter<B: Backend>(
        backend: B,
        target: Op,
        wanted: &'static str,
        change: fn(&mut Meta),
    ) -> Faulty<B> {
        Faulty::new(backend).meta(move |op, name, mut meta| {
            if op == target && name == wanted {
                change(&mut meta);
            }
            meta
        })
    }

    // A subdirectory on another device is a mount point, never crossed.
    let (_guard, root) = tree(&["sub/"]);
    let result = run(&on_another_device(backend, "sub"), &root, true, true);
    assert!(matches!(
        result,
        Err(JetsamError::ContainsNonJunk {
            reason: NonJunkReason::MountPoint,
            ..
        })
    ));

    // The target itself on another device than its parent is refused.
    let (_guard, root) = tree(&[]);
    let result = run(&on_another_device(backend, "t"), &root, true, true);
    assert!(
        matches!(&result, Err(JetsamError::Io { source, .. }) if source.kind() == io::ErrorKind::ResourceBusy),
        "{result:?}"
    );

    // Unusual kinds are never junk.
    let (_guard, root) = tree(&["odd.temp"]);
    let result = run(
        &alter(backend, Op::StatAt, "odd.temp", |meta| {
            meta.kind = FileKind::Other;
        }),
        &root,
        true,
        true,
    );
    assert!(matches!(
        result,
        Err(JetsamError::ContainsNonJunk {
            reason: NonJunkReason::NotRegular(FileKind::Other),
            ..
        })
    ));

    // Flags on a file, on a subdirectory, and on the target block removal.
    for (name, spec) in [
        ("a.temp", &["a.temp"][..]),
        ("sub", &["sub/"][..]),
        ("t", &[][..]),
    ] {
        let (_guard, root) = tree(spec);
        let result = run(
            &alter(backend, Op::StatAt, name, |meta| meta.immutable = true),
            &root,
            true,
            true,
        );
        assert!(
            matches!(&result, Err(JetsamError::Io { source, .. }) if source.kind() == io::ErrorKind::PermissionDenied),
            "{name}: {result:?}"
        );
    }

    // In a sticky directory owned by someone else, another user's file
    // cannot be removed (only when the backend knows users).
    if backend.effective_uid().is_some_and(|uid| uid != 0) {
        let (_guard, root) = tree(&["a.temp"]);
        // The target is staged as a sticky directory owned by one stranger, and
        // a.temp as owned by another: this process may not remove a.temp, and the
        // check must predict it. Staged, because only root can create files that
        // belong to other users.
        let mut stat_dirs = 0;
        let staged = Faulty::new(backend).meta(move |op, name, mut meta| {
            if op == Op::StatAt && name == "a.temp" {
                meta.owner = Some(u32::MAX - 1);
            }
            // The target's own status, read by name before it is opened and
            // from the open directory after (the second stat_dir; the first
            // is the parent's): its entries are judged against the latter.
            let opened_target = op == Op::StatDir && {
                stat_dirs += 1;
                stat_dirs == 2
            };
            if (op == Op::StatAt && name == "t") || opened_target {
                meta.owner = Some(u32::MAX - 2);
                meta.sticky = true;
            }
            meta
        });
        let result = run(&staged, &root, false, false);
        assert!(
            matches!(&result, Err(JetsamError::Io { source, .. }) if source.kind() == io::ErrorKind::PermissionDenied),
            "{result:?}"
        );
    }
}
both_backends!(
    /// Staged metadata is honoured.
    staged_metadata_is_honoured => staged_metadata
);

/// Opening something that is not a directory fails, with or without
/// following links, in both backends.
fn opening_non_directories<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["file.temp"]);
    let dir = backend.open_dir(&root).expect("open the tree");
    assert!(backend.open_dir_at(&dir, OsStr::new("file.temp")).is_err());
    assert!(backend.open_dir(&root.join("file.temp")).is_err());
}
both_backends!(
    /// Files cannot be opened as directories.
    files_are_not_opened_as_directories => opening_non_directories
);

/// Alters, in the metadata that `stat_at` returns for `wanted`, the device,
/// as if it were the mount point of another file system. Every other status
/// is given a device too, as Unix and the Windows backend give one and the
/// path-based backend on Windows does not: without one, nothing could
/// differ from the staged device.
fn on_another_device<B: Backend>(backend: B, wanted: &'static str) -> Faulty<B> {
    Faulty::new(backend).meta(move |op, name, mut meta| {
        meta.device = Some(meta.device.unwrap_or(1));
        if op == Op::StatAt && name == wanted {
            meta.device = Some(u64::MAX);
        }
        meta
    })
}

/// A junk directory is removed whole, whatever its entries are called, even
/// without recursion, and its subdirectories go with it.
fn junk_directories<B: Backend>(backend: B) {
    let (_guard, root) = tree(&[
        "@eaDir/",
        "@eaDir/photo.jpg/",
        "@eaDir/photo.jpg/SYNOPHOTO_THUMB_M.jpg",
        "@eaDir/notes.txt",
        ".AppleDouble/",
        ".AppleDouble/report.pdf",
        ".DS_Store",
    ]);
    // Directories: the root, @eaDir, @eaDir/photo.jpg and .AppleDouble.
    assert_eq!(
        counts(run(&backend, &root, false, false).expect("checked")),
        (4, 4)
    );
    assert_eq!(
        counts(run(&backend, &root, false, true).expect("removed")),
        (4, 4)
    );
    assert!(!root.exists());
}
both_backends!(
    /// Junk directories are removed whole.
    junk_directories_are_removed_whole => junk_directories
);

/// A junk directory never crosses into another file system, at its own
/// level or deeper.
fn junk_directories_and_mount_points<B: Backend + Copy>(backend: B) {
    for wanted in ["@eaDir", "inner"] {
        let (_guard, root) = tree(&["@eaDir/", "@eaDir/inner/", "@eaDir/inner/x"]);
        let result = run(&on_another_device(backend, wanted), &root, true, true);
        assert!(
            matches!(
                result,
                Err(JetsamError::ContainsNonJunk {
                    reason: NonJunkReason::MountPoint,
                    ..
                })
            ),
            "{wanted}: {result:?}"
        );
        assert!(root.join("@eaDir/inner/x").exists());
    }
}
both_backends!(
    /// Junk directories stop at mount points.
    junk_directories_stop_at_mount_points => junk_directories_and_mount_points
);

/// Something with an arbitrary name that appears inside a junk directory
/// while it is being removed is junk too, and is removed after a relisting.
fn junk_directory_newcomers<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["@eaDir/", "@eaDir/a.jpg"]);
    let newcomer = root.join("@eaDir").join("SYNOINDEX_MEDIA_INFO");
    let mut staged = false;
    let racing = Faulty::new(backend).on(move |op, name| {
        if op == Op::Rmdir && name == "@eaDir" && !staged {
            staged = true;
            fs::write(&newcomer, b"").expect("stage a newcomer");
        }
        None
    });
    assert_eq!(
        counts(run(&racing, &root, false, true).expect("removed")),
        (2, 2)
    );
}
both_backends!(
    /// Newcomers inside junk directories are removed.
    junk_directory_newcomers_are_removed => junk_directory_newcomers
);

/// The target itself: an unsafe directory is refused without being
/// entered, and a junk directory is judged by its contents like any other.
fn special_targets<B: Backend>(backend: B) {
    let (_guard, root) = tree(&[".Trashes/", ".Trashes/doc.pdf"]);
    let trashes = root.join(".Trashes");
    match run(&backend, &trashes, true, true) {
        Err(JetsamError::ContainsNonJunk {
            path,
            reason: NonJunkReason::Unsafe(rule),
        }) => {
            assert_eq!(path, trashes);
            assert_eq!(rule.key, ".Trashes");
        }
        other => panic!("unexpected {other:?}"),
    }
    let (_guard, root) = tree(&[".AppleDouble/", ".AppleDouble/photo.jpg"]);
    let apple_double = root.join(".AppleDouble");
    assert!(matches!(
        run(&backend, &apple_double, false, true),
        Err(JetsamError::ContainsNonJunk {
            reason: NonJunkReason::Unlisted,
            ..
        })
    ));
    assert!(apple_double.join("photo.jpg").exists());
}
both_backends!(
    /// Unsafe and junk directories as targets.
    special_directories_as_targets => special_targets
);

/// Gives every status a device, as Unix does and the portable backend on
/// Windows does not, and marks the `nth` status that `wanted` returns (1
/// for the first) as on another device: a file system mounted there at
/// that moment.
fn mounted_at<B: Backend>(backend: B, wanted: Op, nth: usize) -> Faulty<B> {
    let mut seen = 0;
    Faulty::new(backend).meta(move |op, _, mut meta| {
        meta.device = Some(meta.device.unwrap_or(1));
        if op == wanted {
            seen += 1;
            if seen == nth {
                meta.device = Some(u64::MAX);
            }
        }
        meta
    })
}

/// A companion whose file arrives after the check stays, with the file:
/// the companion is looked at again just before it would be unlinked.
fn companion_races<B: Backend + Copy>(backend: B) {
    // The file arrives at the moment the removal looks for it: nothing has
    // been removed, so the refusal is a plain one.
    for (spec, removed) in [
        (&["._photo.jpg"][..], (0, 0)),
        (&["._photo.jpg", "a.temp"][..], (0, 1)),
    ] {
        let (_guard, root) = tree(spec);
        let photo = root.join("photo.jpg");
        let racing = Faulty::new(backend).on(move |op, name| {
            if op == Op::StatAt && name == "photo.jpg" && !photo.exists() {
                fs::write(&photo, b"").expect("the file arrives");
            }
            None
        });
        let result = run(&racing, &root, false, true);
        let refusal = match result {
            Err(JetsamError::Incomplete {
                removed: done,
                source,
            }) => {
                assert_eq!(counts(done), removed);
                *source
            }
            Err(other) => {
                assert_eq!(removed, (0, 0));
                other
            }
            Ok(outcome) => panic!("removed {outcome}"),
        };
        assert!(
            matches!(
                &refusal,
                JetsamError::ContainsNonJunk { path, reason: NonJunkReason::Accompanies(_) }
                    if path.ends_with("._photo.jpg")
            ),
            "{refusal:?}"
        );
        assert!(root.join("._photo.jpg").exists(), "the companion stays");
        assert!(root.join("photo.jpg").exists());
    }
    // Companions of junk, and of a describer, go once what they accompany
    // has gone (ordinary entries are removed first).
    for spec in [
        &["._a.temp", "a.temp"][..],
        &["._.DS_Store", ".DS_Store"][..],
    ] {
        let (_guard, root) = tree(spec);
        assert_eq!(
            counts(run(&backend, &root, false, true).expect("removed")),
            (1, 2)
        );
    }
}
both_backends!(
    /// Companions are looked at again just before they are removed.
    companions_are_checked_again => companion_races
);

/// A failure to look again (at a companion's file, or at a directory before
/// its describers go) stops the removal with an I/O error naming the entry,
/// after whatever was removed before it.
fn second_looks_fail<B: Backend + Copy>(backend: B) {
    // The companion's file cannot be examined: nothing has been removed.
    let (_guard, root) = tree(&["._photo.jpg"]);
    let failing = Faulty::new(backend).on(|op, name| {
        (op == Op::StatAt && name == "photo.jpg").then(|| error(io::ErrorKind::PermissionDenied))
    });
    let result = run(&failing, &root, false, true);
    assert!(
        matches!(&result, Err(JetsamError::Io { path, .. }) if path.ends_with("._photo.jpg")),
        "{result:?}"
    );
    assert!(root.join("._photo.jpg").exists());

    // The directory cannot be listed again before its describer goes: the
    // third listing (phase 1, phase 2, then the look before the describer).
    let (_guard, root) = tree(&[".DS_Store", "a.temp"]);
    let mut lists = 0;
    let failing = Faulty::new(backend).on(move |op, _| {
        lists += usize::from(op == Op::List);
        (op == Op::List && lists == 3).then(|| error(io::ErrorKind::PermissionDenied))
    });
    let result = run(&failing, &root, false, true);
    assert!(
        matches!(&result, Err(JetsamError::Incomplete { removed, source })
            if counts(*removed) == (0, 1) && matches!(**source, JetsamError::Io { .. })),
        "{result:?}"
    );
    assert!(root.join(".DS_Store").exists());
}
both_backends!(
    /// Failures of the second looks are reported.
    second_looks_are_reported_when_they_fail => second_looks_fail
);

/// Describers go last, after the directory has been listed again: whatever
/// arrived meanwhile is dealt with first, and a describer never goes while
/// something it could describe is there.
fn describer_gate<B: Backend + Copy>(backend: B) {
    // A photo arrives once the junk is gone: the .DS_Store that may hold
    // its Finder comment stays.
    let (_guard, root) = tree(&[".DS_Store", "a.temp"]);
    let photo = root.join("photo.jpg");
    let racing = Faulty::new(backend).on(move |op, name| {
        if op == Op::Unlink && name == "a.temp" {
            fs::write(&photo, b"").expect("the photo arrives");
        }
        None
    });
    let result = run(&racing, &root, false, true);
    assert!(
        matches!(
            &result,
            Err(JetsamError::Incomplete { removed, source })
                if counts(*removed) == (0, 1)
                    && matches!(**source, JetsamError::ContainsNonJunk { reason: NonJunkReason::Unlisted, .. })
        ),
        "{result:?}"
    );
    assert!(root.join(".DS_Store").exists(), "the describer stays");

    // Junk that arrives is removed first, then the describer.
    let (_guard, root) = tree(&[".DS_Store", ".AppleDouble/", ".AppleDouble/a.jpg", "a.temp"]);
    let newcomer = root.join("b.temp");
    let racing = Faulty::new(backend).on(move |op, name| {
        if op == Op::Unlink && name == "a.temp" {
            fs::write(&newcomer, b"").expect("junk arrives");
        }
        None
    });
    assert_eq!(
        counts(run(&racing, &root, false, true).expect("removed")),
        (2, 4)
    );

    // Junk that keeps arriving exhausts the bounded relisting: the removal
    // stops, and the describer stays.
    let (_guard, root) = tree(&[".DS_Store", "n0.temp"]);
    let folder = root.clone();
    let mut next = 0;
    let racing = Faulty::new(backend).on(move |op, name| {
        if op == Op::Unlink && name.as_encoded_bytes().starts_with(b"n") {
            next += 1;
            fs::write(folder.join(format!("n{next}.temp")), b"").expect("junk arrives");
        }
        None
    });
    let result = run(&racing, &root, false, true);
    assert!(
        matches!(
            &result,
            Err(JetsamError::Incomplete { removed, source })
                if counts(*removed) == (0, usize::from(MAX_RELISTS) + 1)
                    && matches!(&**source, JetsamError::Io { source, .. } if source.to_string().contains("kept arriving"))
        ),
        "{result:?}"
    );
    assert!(root.join(".DS_Store").exists());
}
both_backends!(
    /// Describers wait for a fresh look at their directory.
    describers_go_last => describer_gate
);

/// Finding WALK-2 of the final review of the Windows engines: the look
/// comes before **each** describer, not before the first alone. A photo
/// that arrives while a describer folder (`.AppleDouble`) is being emptied,
/// entry by entry, keeps the next describer (`.DS_Store`, which may hold its
/// Finder comment) where it is; without an arrival, each describer goes
/// after its own look.
fn each_describer_gate<B: Backend + Copy>(backend: B) {
    let (_guard, root) = tree(&[
        ".AppleDouble/",
        ".AppleDouble/a.jpg",
        ".AppleDouble/b.jpg",
        ".DS_Store",
        "x.temp",
    ]);
    let photo = root.join("photo.jpg");
    let racing = Faulty::new(backend).on(move |op, name| {
        if op == Op::Unlink && name == "a.jpg" {
            fs::write(&photo, b"a photo").expect("the photo arrives");
        }
        None
    });
    let result = run(&racing, &root, false, true);
    assert!(
        matches!(
            &result,
            Err(JetsamError::Incomplete { removed, source })
                if counts(*removed) == (1, 3)
                    && matches!(&**source, JetsamError::ContainsNonJunk { path, reason: NonJunkReason::Unlisted }
                        if path == &root.join("photo.jpg"))
        ),
        "{result:?}"
    );
    assert!(root.join(".DS_Store").exists(), "the describer stays");

    // No arrival: in the removal, the folder is listed once on its
    // opening, then once before each of its two describers.
    let (_guard, root) = tree(&[".AppleDouble/", ".AppleDouble/a.jpg", ".DS_Store", "x.temp"]);
    let listings = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = std::rc::Rc::clone(&listings);
    let mut removing = false;
    let watched = Faulty::new(backend).on(move |op, _| {
        removing |= op == Op::Unlink;
        if removing && op == Op::List {
            counted.set(counted.get() + 1);
        }
        None
    });
    assert_eq!(
        counts(run(&watched, &root, false, true).expect("removed")),
        (2, 3)
    );
    // Two looks before the describers, and the listing of .AppleDouble.
    assert_eq!(listings.get(), 3);
}
both_backends!(
    /// Each describer waits for a fresh look at its directory.
    each_describer_waits_for_a_fresh_look => each_describer_gate
);

/// Finding WALK-6 of the final review of the Windows engines: the file
/// that a companion accompanies is judged by the name its folder stores.
/// On a case-insensitive volume (macOS, Windows), `._Thumbs.db` finds a
/// `THUMBS.DB` that arrived after the check, which the rules do not call
/// junk: the companion stays. On a case-sensitive one (Linux), `Thumbs.db`
/// is not there, the companion goes, and `THUMBS.DB` stops the removal.
fn companions_by_stored_names<B: Backend + Copy>(backend: B) {
    let (_guard, root) = tree(&["._Thumbs.db", "a.temp"]);
    let arrival = root.join("THUMBS.DB");
    let racing = Faulty::new(backend).on(move |op, name| {
        if op == Op::Unlink && name == "a.temp" {
            fs::write(&arrival, b"not junk by its name").expect("the file arrives");
        }
        None
    });
    let result = run(&racing, &root, false, true);
    let insensitive = root.join("thumbs.db").exists();
    if insensitive {
        assert!(
            matches!(&result, Err(JetsamError::Incomplete { source, .. })
                if matches!(&**source, JetsamError::ContainsNonJunk { path, reason: NonJunkReason::Accompanies(_) }
                    if path == &root.join("._Thumbs.db"))),
            "{result:?}"
        );
        assert!(root.join("._Thumbs.db").exists(), "the companion stays");
    } else {
        assert!(
            matches!(&result, Err(JetsamError::Incomplete { source, .. })
                if matches!(&**source, JetsamError::ContainsNonJunk { path, reason: NonJunkReason::Unlisted }
                    if path == &root.join("THUMBS.DB"))),
            "{result:?}"
        );
    }
    assert!(root.join("THUMBS.DB").exists());

    // The same, staged on every volume: the file the companion accompanies
    // arrives under the companion's own spelling, which every volume finds,
    // and its folder stores it under another (as a volume that ignores case
    // finds `Thumbs.db` stored as `THUMBS.DB`): judged by the stored name,
    // which is not junk, it keeps the companion, though the name looked
    // for is junk.
    let (_guard, root) = tree(&["._Thumbs.db", "a.temp"]);
    let arrival = root.join("Thumbs.db");
    let respelled = Faulty::new(backend)
        .on(move |op, name| {
            if op == Op::Unlink && name == "a.temp" {
                fs::write(&arrival, b"").expect("the file arrives");
            }
            None
        })
        .listing(|names| {
            names
                .into_iter()
                .map(|name| {
                    if name == "Thumbs.db" {
                        OsString::from("THUMBS.DB")
                    } else {
                        name
                    }
                })
                .collect()
        });
    let result = run(&respelled, &root, false, true);
    assert!(
        matches!(&result, Err(JetsamError::Incomplete { source, .. })
            if matches!(&**source, JetsamError::ContainsNonJunk { path, reason: NonJunkReason::Accompanies(_) }
                if path == &root.join("._Thumbs.db"))),
        "{result:?}"
    );
    assert!(root.join("._Thumbs.db").exists(), "the companion stays");
    assert!(root.join("Thumbs.db").exists());

    // The look at the stored names failing stops the removal, naming the
    // companion. A companion of a companion is staged: in the removal the
    // plain junk goes first, then the companions in byte order, so that
    // `._._Thumbs.db` is judged while `._Thumbs.db`, which it accompanies,
    // is still there. Each phase lists the target (1 and 2); the third
    // listing is that look (the same case as the Python package's
    // `test_companions_whose_listing_fails_stop_the_removal`).
    let (_guard, root) = tree(&["._._Thumbs.db", "._Thumbs.db", "Thumbs.db"]);
    let mut listings = 0;
    let failing = Faulty::new(backend).on(move |op, _| {
        if op == Op::List {
            listings += 1;
            if listings == 3 {
                return Some(error(io::ErrorKind::PermissionDenied));
            }
        }
        None
    });
    let result = run(&failing, &root, false, true);
    assert!(
        matches!(&result, Err(JetsamError::Incomplete { removed, source })
            if counts(*removed) == (0, 1)
                && matches!(&**source, JetsamError::Io { path, source }
                    if path == &root.join("._._Thumbs.db")
                        && source.kind() == io::ErrorKind::PermissionDenied)),
        "{result:?}"
    );
    assert!(root.join("._._Thumbs.db").exists() && root.join("._Thumbs.db").exists());
}
both_backends!(
    /// Companions are judged by the stored name of the file they accompany.
    companions_are_judged_by_stored_names => companions_by_stored_names
);

/// Finding TP2 of the final review of the Windows engines: an entry that
/// another program has marked for deletion, and still holds open, stays in
/// its folder until that program closes it, so the check refuses it (in
/// the backend's words), and nothing is removed; in the removal, where it
/// is met only if it was marked after the check, it has gone as far as the
/// removal is concerned, and is not counted. The state comes from the
/// Windows backend; here it is injected, so that the walk's decision is
/// tested on every backend.
fn being_deleted_by_others<B: Backend + Copy>(backend: B) {
    let (_guard, root) = tree(&["a.temp", "p.temp"]);
    let mut seen = 0;
    let marked = Faulty::new(backend).on(move |op, name| {
        if op == Op::StatAt && name == "p.temp" {
            seen += 1;
            if seen == 1 {
                return Some(super::backend::being_deleted());
            }
        }
        None
    });
    let result = run(&marked, &root, false, true);
    assert!(
        matches!(&result, Err(JetsamError::Io { path, source })
            if path == &root.join("p.temp")
                && source.kind() == io::ErrorKind::ResourceBusy
                && source.to_string() == super::backend::BEING_DELETED),
        "{result:?}"
    );
    assert!(root.join("a.temp").exists(), "nothing removed");
    // Marked between the phases, and closed at once: skipped, not counted,
    // then removed when its folder is listed again.
    let mut seen = 0;
    let later = Faulty::new(backend).on(move |op, name| {
        if op == Op::StatAt && name == "p.temp" {
            seen += 1;
            if seen == 2 {
                return Some(super::backend::being_deleted());
            }
        }
        None
    });
    assert_eq!(
        counts(run(&later, &root, false, true).expect("removed")),
        (1, 2)
    );
    assert!(!root.exists());
}
both_backends!(
    /// Entries being deleted by others are refused by the check.
    entries_being_deleted_by_others_are_refused_beforehand => being_deleted_by_others
);

/// A backend that does not pin its folders looks at the parent of the target
/// by its path before each deletion, and finds there something else than the
/// folder it opened: here a file. The removal stops, as moved, before
/// anything is removed. Staged through what the look reports, since on a
/// backend that pins its folders the parent cannot be moved at all (the
/// claim not to pin makes the walk look all the same), so that the look's
/// answer is tested on every platform.
fn relocated_parents<B: Backend + Copy>(backend: B) {
    let (_guard, root) = tree(&["a.temp"]);
    let lying = Faulty::new(Claiming::<_, false>(backend)).meta(|op, _, mut meta| {
        if op == Op::StatPath {
            meta.kind = FileKind::RegularFile;
        }
        meta
    });
    let result = run(&lying, &root, false, true);
    let stopped = match &result {
        Err(JetsamError::Incomplete { removed, source }) => {
            assert_eq!(counts(*removed), (0, 0), "{result:?}");
            &**source
        }
        Err(error) => error,
        Ok(outcome) => panic!("removed {outcome}"),
    };
    assert!(
        matches!(stopped, JetsamError::Io { source, .. } if source.to_string() == MOVED),
        "{result:?}"
    );
    assert!(root.join("a.temp").exists());
}
both_backends!(
    /// A parent found replaced by its path stops the removal.
    parents_found_replaced_stop_the_removal => relocated_parents
);

/// Findings WALK-5 and TP9 of the final review of the Windows engines: the
/// parent of the target, moved during the removal (here into a volume's
/// Trash, a folder above it along), is noticed before the next deletion,
/// and the removal stops there; whether something else then lies at its
/// path, or nothing, or the look itself fails. A backend that pins its
/// folders (Windows) holds the parent, so the move fails, and the removal
/// finishes where it was.
fn moved_parents<B: Backend + Copy>(backend: B) {
    for after in ["nothing", "another", "unreadable"] {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let base = guard.path();
        let project = base.join("project");
        let build = project.join("build");
        fs::create_dir_all(build.join("sub")).expect("create the tree");
        for file in ["a.temp", "b.temp", "sub/c.temp"] {
            fs::write(build.join(file), b"junk").expect("a junk file");
        }
        let trash = base.join(".Trashes").join("501");
        fs::create_dir_all(&trash).expect("create a Trash");
        let (from, to) = (project.clone(), trash.join("project"));
        let moved = std::rc::Rc::new(std::cell::Cell::new(None));
        let told = std::rc::Rc::clone(&moved);
        let mut failing = false;
        let racing = Faulty::new(backend).on(move |op, _| {
            if op == Op::Unlink && told.get().is_none() {
                let outcome = fs::rename(&from, &to);
                told.set(Some(
                    outcome.as_ref().map_err(io::Error::raw_os_error).copied(),
                ));
                if outcome.is_ok() && after == "another" {
                    fs::create_dir(&from).expect("another folder in its place");
                }
                // The looks by path fail only once the parent has gone: where the
                // move failed (a backend that pins), nothing is staged.
                failing = outcome.is_ok() && after == "unreadable";
            }
            (failing && op == Op::StatPath).then(|| error(io::ErrorKind::PermissionDenied))
        });
        let result = run(&racing, &build, true, true);
        // A backend that pins its folders holds the parent: the move fails.
        if let Some(Err(code)) = moved.get() {
            assert!(matches!(code, Some(32 | 5)), "{after}: {code:?}");
            assert_eq!(counts(result.expect("removed in place")), (2, 3), "{after}");
            continue;
        }
        assert_eq!(moved.get(), Some(Ok(())), "{after}");
        let trashed = trash.join("project").join("build");
        // Whatever else, nothing was emptied inside the Trash.
        assert!(
            trashed.join("b.temp").exists() && trashed.join("sub/c.temp").exists(),
            "{after}: emptied inside the Trash ({result:?})"
        );
        // The path-based backend of Windows knows no identities: another
        // folder at the parent's path is one it cannot tell, and it finds
        // nothing of the tree under it (nothing is removed there either).
        if after == "another" && !reports_inodes(&backend) {
            assert!(
                matches!(result, Ok(outcome) if counts(outcome) == (0, 0)),
                "{result:?}"
            );
            continue;
        }
        // The first file went in the instant after its look (through the
        // descriptor that follows its folder; the path-based backend found
        // nothing at its path), and the next look found the parent gone
        // from its place.
        let (removed, stopped) = match &result {
            Err(JetsamError::Incomplete { removed, source }) => (counts(*removed), &**source),
            Err(error) => ((0, 0), error),
            Ok(outcome) => panic!("{after}: removed {outcome}"),
        };
        assert!(
            removed == (0, 1) || removed == (0, 0),
            "{after}: {result:?}"
        );
        assert!(
            matches!(stopped, JetsamError::Io { path, source }
            if path == &project
                && if after == "unreadable" {
                    source.kind() == io::ErrorKind::PermissionDenied
                } else {
                    source.to_string() == MOVED
                }),
            "{after}: {result:?}"
        );
    }
}
/// Parents moved during the removal stop it, on every backend that does
/// not pin its folders, and cannot be moved where one does (a backend that
/// claims to pin without doing so has the walk look at nothing, by design,
/// so it is not run here).
#[test]
fn parents_moved_during_the_removal_stop_it() {
    moved_parents(PortableBackend);
    #[cfg(unix)]
    moved_parents(FdBackend);
    #[cfg(windows)]
    moved_parents(WindowsBackend);
    #[cfg(windows)]
    moved_parents(Claiming::<_, false>(WindowsBackend));
}

/// Whether `backend` reports an identity (an inode or a file identifier)
/// for the directories it opens, which is what lets the walk notice a
/// directory replaced between its examination and its opening.
fn reports_inodes<B: Backend>(backend: &B) -> bool {
    let (_guard, root) = tree(&[]);
    backend
        .open_dir(&root)
        .and_then(|dir| backend.stat_dir(&dir))
        .is_ok_and(|meta| meta.inode.is_some())
}

/// A file system mounted on a subdirectory between its status and its
/// opening, or on the target between the phases, is refused before
/// anything on it is touched; so is a directory replaced between its
/// status and its opening.
fn late_mounts<B: Backend + Copy>(backend: B) {
    // stat_dir is called for the parent (1), the target opened for phase 1
    // (2), each subdirectory opened (3 on), and the target reopened for
    // phase 2.
    let (_guard, root) = tree(&["sub/", "sub/a.temp"]);
    let result = run(&mounted_at(backend, Op::StatDir, 3), &root, true, true);
    assert!(
        matches!(
            &result,
            Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::MountPoint })
                if path.ends_with("sub")
        ),
        "{result:?}"
    );
    assert!(root.join("sub/a.temp").exists());

    // The target, in either phase (2 and, without subdirectories, 3).
    for nth in [2, 3] {
        let (_guard, root) = tree(&["a.temp"]);
        let result = run(&mounted_at(backend, Op::StatDir, nth), &root, false, true);
        assert!(
            matches!(&result, Err(JetsamError::Io { source, .. }) if source.kind() == io::ErrorKind::ResourceBusy),
            "{nth}: {result:?}"
        );
        assert!(root.join("a.temp").exists());
    }

    // A subdirectory, and the target, whose status shows another inode
    // than what is then opened: replaced in between. A backend without
    // inodes (the path-based one on Windows) cannot tell, and is not asked
    // to; the handle-based backends of Unix and Windows both can.
    if reports_inodes(&backend) {
        for (wanted, spec) in [("sub", &["sub/", "sub/a.temp"][..]), ("t", &["a.temp"][..])] {
            let (_guard, root) = tree(spec);
            let swapped = Faulty::new(backend).meta(move |op, name, mut meta| {
                if op == Op::StatAt && name == wanted {
                    meta.inode = meta.inode.map(|inode| inode ^ 1);
                }
                meta
            });
            let result = run(&swapped, &root, true, true);
            assert!(
                matches!(&result, Err(JetsamError::Io { source, .. }) if source.to_string().contains("replaced")),
                "{wanted}: {result:?}"
            );
            assert!(root.join("a.temp").exists() || root.join("sub/a.temp").exists());
        }
    }
}
both_backends!(
    /// Mounts that appear late, and directories replaced, are refused.
    late_mounts_are_refused => late_mounts
);

/// An unsafe directory is refused as the target in any spelling of its
/// name, and so is anything inside one.
fn unsafe_targets<B: Backend + Copy>(backend: B) {
    let guard = tempfile::tempdir().expect("a temporary directory");
    for target in [".TRASHES", ".trashes", ".Trashes/501", ".fseventsd/x/y"] {
        let root = guard.path().join(target);
        fs::create_dir_all(&root).expect("create the target");
        fs::write(root.join("a.temp"), b"").expect("create a junk file");
        let result = run(&backend, &root, false, true);
        let inside = target.contains('/');
        assert!(
            matches!(
                &result,
                Err(JetsamError::ContainsNonJunk { reason, .. })
                    if matches!(reason, NonJunkReason::InsideUnsafe(_)) == inside
                        && matches!(reason, NonJunkReason::Unsafe(_) | NonJunkReason::InsideUnsafe(_))
            ),
            "{target}: {result:?}"
        );
        assert!(root.join("a.temp").exists(), "{target}");
    }
}
both_backends!(
    /// Unsafe targets are refused in any spelling, and inside them too.
    unsafe_targets_are_refused => unsafe_targets
);

/// A folder listed as unsafe is refused wherever a walk meets it, under any
/// ASCII spelling of its name or by a directory pattern, with or without
/// `recursive`, in the check and in the removal alike, before anything is
/// removed; the refusal names the folder as it is stored and the rule that
/// decided. The defect of 2nd December 2026: `base/.trash`, holding only a
/// `.DS_Store`, was compared exactly with `.Trash`, entered, and removed
/// with `base`, though named as the target it was refused.
fn unsafe_folders_met_in_any_spelling<B: Backend>(backend: B) {
    for (folder, key) in [
        (".trash", ".Trash"),
        (".TRASHES", ".Trashes"),
        ("$recycle.bin", "$Recycle.Bin"),
        (".Trash-1001", ".Trash-*"),
        (".trash-1234", ".Trash-*"),
    ] {
        for recursive in [false, true] {
            for remove in [false, true] {
                let inner = format!("{folder}/");
                let store = format!("{folder}/.DS_Store");
                let (_guard, root) = tree(&["a.temp", &inner, &store]);
                let result = run(&backend, &root, recursive, remove);
                assert!(
                    matches!(
                        &result,
                        Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::Unsafe(rule) })
                            if *path == root.join(folder) && rule.key == key
                    ),
                    "{folder}, recursive {recursive}, remove {remove}: {result:?}"
                );
                assert!(
                    root.join("a.temp").exists() && root.join(&store).exists(),
                    "{folder}: nothing may be removed"
                );
            }
        }
    }
}
both_backends!(
    /// Unsafe folders are refused wherever a walk meets them, in any spelling
    /// and by directory patterns.
    unsafe_folders_are_refused_in_any_spelling => unsafe_folders_met_in_any_spelling
);

/// A target refused by name names the rule of the one judgement of folder
/// names: an unsafe name in another ASCII case, or a directory pattern; a
/// folder inside one is refused as lying inside it, by the same rule.
fn unsafe_targets_by_their_rules<B: Backend>(backend: B) {
    for (target, key, inside) in [
        (".trash", ".Trash", false),
        ("$recycle.bin", "$Recycle.Bin", false),
        (".Trash-1001", ".Trash-*", false),
        (".trash-1234", ".Trash-*", false),
        (".trash/old", ".Trash", true),
        (".TRASH-1001/files", ".Trash-*", true),
    ] {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let root = guard.path().join(target);
        fs::create_dir_all(&root).expect("create the target");
        fs::write(root.join("a.temp"), b"").expect("create a junk file");
        let result = run(&backend, &root, true, true);
        let refused = match &result {
            Err(JetsamError::ContainsNonJunk {
                path,
                reason: NonJunkReason::Unsafe(rule),
            }) => Some((path.clone(), rule.key, false)),
            Err(JetsamError::ContainsNonJunk {
                path,
                reason: NonJunkReason::InsideUnsafe(rule),
            }) => Some((path.clone(), rule.key, true)),
            _ => None,
        };
        assert_eq!(
            refused,
            Some((root.clone(), key, inside)),
            "{target}: {result:?}"
        );
        assert!(root.join("a.temp").exists(), "{target}");
    }
}
both_backends!(
    /// Unsafe targets in another spelling, or matched by a directory
    /// pattern, are refused by their rules.
    unsafe_targets_are_refused_by_their_rules => unsafe_targets_by_their_rules
);

/// Everything inside a junk folder is junk, whatever it is called: a folder
/// named like an unsafe one inside `__pycache__` goes with it, in any
/// spelling, with or without `recursive` (the owner's decision of 2nd
/// December 2026, which keeps the rule that a junk folder goes whole).
fn unsafe_names_inside_junk_folders<B: Backend>(backend: B) {
    for recursive in [false, true] {
        let (_guard, root) = tree(&[
            "__pycache__/",
            "__pycache__/.Trashes/",
            "__pycache__/.Trashes/a.txt",
            "__pycache__/.trash/",
            "__pycache__/.Trash-1001/",
        ]);
        assert_eq!(
            counts(run(&backend, &root, recursive, true).expect("removed")),
            (5, 1)
        );
        assert!(!root.exists());
    }
}
both_backends!(
    /// Unsafe names inside a junk folder go with it.
    unsafe_names_inside_junk_folders_go_with_it => unsafe_names_inside_junk_folders
);

/// On the Mac's own volume, which ignores case, `base/.trash` is the very
/// folder that `base/.Trash` names (the same inode), and removing `base`
/// recursively is refused at it, by the rule `.Trash`, with nothing
/// removed: the reproduction of the report of 2nd December 2026, which
/// found the walk removing it there.
#[cfg(target_os = "macos")]
#[test]
fn another_spelling_of_the_trash_on_the_macs_own_volume() {
    use std::os::unix::fs::MetadataExt;
    let guard = tempfile::tempdir().expect("a temporary directory");
    let base = guard.path().join("base");
    let trash = base.join(".trash");
    fs::create_dir_all(&trash).expect("create base/.trash");
    fs::write(trash.join(".DS_Store"), b"").expect("create a describer");
    // The case is staged as the report found it, or the test fails: a Mac
    // whose temporary folder lies on a volume that tells case apart cannot
    // stage it.
    let folded = fs::metadata(base.join(".Trash")).expect("the volume ignores case");
    let stored = fs::metadata(&trash).expect("stat base/.trash");
    assert_eq!(
        (folded.dev(), folded.ino()),
        (stored.dev(), stored.ino()),
        "the volume opens .trash for .Trash"
    );
    for remove in [false, true] {
        let result = if remove {
            crate::remove_empty_dir(&base, &Options::new().recursive(true))
        } else {
            crate::check_removable(&base, &Options::new().recursive(true))
        };
        assert!(
            matches!(
                &result,
                Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::Unsafe(rule) })
                    if *path == trash && rule.key == ".Trash"
            ),
            "{result:?}"
        );
    }
    assert!(trash.join(".DS_Store").exists(), "nothing may be removed");
}

/// A target that is, by identity, the directory an unsafe rule names is
/// refused, whatever spelling reached it: staged here by giving `t` the
/// identity of a real `.Trashes` beside it, as a case-insensitive volume
/// (`.Traſhes`) or a Windows 8.3 name would.
fn unsafe_by_identity_scenario<B: Backend + Copy>(backend: B) {
    let (_guard, root) = tree(&["a.temp"]);
    let parent = root.parent().expect("a parent").to_path_buf();
    fs::create_dir(parent.join(".Trashes")).expect("create .Trashes");
    let dir = backend.open_dir(&parent).expect("open the parent");
    let trash = backend
        .stat_at(&dir, OsStr::new(".Trashes"))
        .expect("stat .Trashes");
    // Platforms without identities (Windows paths) cannot tell.
    if trash.inode.is_none() {
        return;
    }
    let staged = Faulty::new(backend).meta(move |op, name, mut meta| {
        if op == Op::StatAt && name == "t" {
            meta.device = trash.device;
            meta.inode = trash.inode;
        }
        meta
    });
    let result = run(&staged, &root, false, true);
    assert!(
        matches!(&result, Err(JetsamError::ContainsNonJunk { reason: NonJunkReason::Unsafe(rule), .. }) if rule.key == ".Trashes"),
        "{result:?}"
    );
    assert!(root.join("a.temp").exists());
}
both_backends!(
    /// Unsafe directories are recognised by identity under any spelling.
    unsafe_directories_are_recognised_by_identity => unsafe_by_identity_scenario
);

/// On a volume that folds case, `.Traſhes` (a long s) opens `.Trashes`,
/// and is refused; where the volume does not fold, it is another directory.
#[test]
fn folded_spellings_of_unsafe_directories() {
    let guard = tempfile::tempdir().expect("a temporary directory");
    let trash = guard.path().join(".Trashes");
    fs::create_dir(&trash).expect("create .Trashes");
    fs::write(trash.join("a.temp"), b"").expect("create a junk file");
    let folded = guard.path().join(".Tra\u{17f}hes");
    if !folded.exists() {
        return; // A volume that does not fold Unicode case.
    }
    let result = crate::remove_empty_dir(&folded, &Options::new());
    assert!(
        matches!(
            &result,
            Err(JetsamError::ContainsNonJunk {
                reason: NonJunkReason::Unsafe(_),
                ..
            })
        ),
        "{result:?}"
    );
    assert!(trash.join("a.temp").exists());
}

/// The handle-based backend of the platform, which binds every operation to
/// the directory it walks (the path-based backend's "handle" is the path
/// itself, so a directory moved out of its place is no longer its handle).
#[cfg(unix)]
type HandleBackend = FdBackend;
/// The handle-based backend of the platform (see above).
#[cfg(windows)]
type HandleBackend = WindowsBackend;

/// Whether `result` stopped the removal because a directory (or an entry)
/// was moved or replaced, plainly or after something was removed.
fn stopped_as_moved(result: &crate::error::Result<RemoveOutcome>) -> bool {
    let error = match result {
        Err(JetsamError::Incomplete { source, .. }) => &**source,
        Err(error) => error,
        Ok(_) => return false,
    };
    matches!(error, JetsamError::Io { source, .. } if source.to_string() == MOVED)
}

/// Makes `link` a link to the directory `target`: a symbolic link on Unix,
/// a junction on Windows (which needs no privilege).
fn directory_link(link: &Path, target: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).expect("create a link");
    #[cfg(windows)]
    windows::junction(link, target);
}

/// Removes the link `link` (and nothing it leads to).
fn remove_directory_link(link: &Path) {
    #[cfg(unix)]
    fs::remove_file(link).expect("remove a link");
    #[cfg(windows)]
    fs::remove_dir(link).expect("remove a junction");
}

/// The staging of finding RA2: a junk folder, emptied by the removal, is
/// moved out of the tree just before it is removed, a folder that is not
/// empty is put under its name, and a program writes into the folder where
/// it went. Returns the guard, the tree, and the file written outside.
fn moved_junk_folder<B: Backend>(backend: B) -> (Faulty<B>, tempfile::TempDir, PathBuf, PathBuf) {
    let (guard, root) = tree(&["@eaDir/", "@eaDir/a.jpg", "@eaDir/b.jpg"]);
    let outside = guard.path().join("outside");
    fs::create_dir(&outside).expect("create the outside folder");
    let junk = root.join("@eaDir");
    let moved = outside.join("Project");
    let report = moved.join("report.docx");
    let written = report.clone();
    let mut staged = false;
    let racing = Faulty::new(backend).on(move |op, name| {
        if op == Op::Rmdir && name == "@eaDir" && !staged {
            staged = true;
            fs::rename(&junk, &moved).expect("move the junk folder out of the tree");
            fs::create_dir(&junk).expect("a newcomer under its name");
            fs::write(junk.join("newcomer.txt"), b"in the tree").expect("not empty");
            fs::write(&written, b"VICTIM REPORT").expect("a program writes outside");
        }
        None
    });
    (racing, guard, root, report)
}

/// Finding RA2, on every backend: a folder moved out of the tree is never
/// listed again and emptied where it went; what was written there stays.
fn moved_frames<B: Backend>(backend: B) {
    let (racing, _guard, root, report) = moved_junk_folder(backend);
    let _ = run(&racing, &root, false, true);
    assert_eq!(
        fs::read(&report).expect("the file outside the tree stays"),
        b"VICTIM REPORT"
    );
}
both_backends!(
    /// Folders moved out of the tree are never emptied where they went.
    moved_folders_are_never_emptied_where_they_went => moved_frames
);

/// The same, through the handle-based backend, which follows the folder:
/// the removal stops, as a folder moved or replaced, and the newcomer put
/// under the folder's name stays too.
#[test]
fn moved_folders_stop_the_handle_backend() {
    let (racing, _guard, root, report) = moved_junk_folder(HandleBackend::default());
    let result = run(&racing, &root, false, true);
    assert!(stopped_as_moved(&result), "{result:?}");
    assert!(report.exists());
    assert!(root.join("@eaDir").join("newcomer.txt").exists());
}

/// Whether `result` stopped the removal as a folder moved or replaced,
/// plainly, before anything was removed.
fn stopped_as_moved_at_once(result: &crate::error::Result<RemoveOutcome>) -> bool {
    matches!(result, Err(JetsamError::Io { source, .. }) if source.to_string() == MOVED)
}

/// Whether `result` stopped the removal as a folder moved or replaced, once
/// `removed` (directories, files) had gone.
fn stopped_as_moved_after(
    result: &crate::error::Result<RemoveOutcome>,
    removed: (usize, usize),
) -> bool {
    matches!(result, Err(JetsamError::Incomplete { removed: done, .. }) if counts(*done) == removed)
        && stopped_as_moved(result)
}

/// A folder that leaves its place in the middle of its removal stops it,
/// on a backend that does not pin its folders, whenever the walk next looks
/// at the chain: before a file of it is deleted, before it is listed again,
/// or before it is removed; the files that went with it stay where they
/// went. Only a folder whose own name nothing holds when it is itself to be
/// removed is done with, and not counted. A failure of a look at any level
/// of the chain stops the removal too, naming that level.
///
/// Run against the backends that do not pin their folders, as they are (see
/// [`folders_that_leave_their_place_stop_the_removal`]): on Windows no
/// folder can be moved while the walk holds it.
fn folders_leaving_their_place<B: Backend + Copy>(backend: B) {
    // Moved away (nothing in its place) or replaced, as its first file is
    // examined in the removal (its second examination: the first is the
    // check's), before the look that precedes the file's deletion: that
    // file, and the describer, stay where they went. (Moved later, between
    // that look and the deletion, the file would go where it went: the last
    // instant, which no look can close on a backend that does not pin.)
    for replaced in [false, true] {
        let (guard, root) = tree(&["sub/", "sub/a.temp", "sub/.DS_Store"]);
        let sub = root.join("sub");
        let away = guard.path().join("away");
        let (mut seen, mut staged) = (0, false);
        let racing = Faulty::new(backend).on(move |op, name| {
            if op == Op::StatAt && name == "a.temp" {
                seen += 1;
            }
            if seen == 2 && !staged {
                staged = true;
                fs::rename(&sub, &away).expect("move the folder away");
                if replaced {
                    fs::create_dir(&sub).expect("another folder under its name");
                }
            }
            None
        });
        let result = run(&racing, &root, true, true);
        let away = guard.path().join("away");
        assert!(
            away.join("a.temp").exists() && away.join(".DS_Store").exists(),
            "{replaced}: what went with the folder stays ({result:?})"
        );
        // The path-based backend of Windows reports no identities: a folder
        // put under the name is the folder there, to it.
        if !replaced || reports_inodes(&backend) {
            assert!(stopped_as_moved_at_once(&result), "{replaced}: {result:?}");
        }
    }

    // Gone, nothing in its place, once its files are gone and before it is
    // removed: done with, not counted, and the rest goes.
    let (guard, root) = tree(&["sub/", "sub/b.temp"]);
    let (sub, away) = (root.join("sub"), guard.path().join("away"));
    let (mut unlinked, mut staged) = (false, false);
    let racing = Faulty::new(backend).on(move |op, name| {
        unlinked |= op == Op::Unlink;
        if unlinked && op == Op::StatAt && name == "sub" && !staged {
            staged = true;
            fs::rename(&sub, &away).expect("move the folder away");
        }
        None
    });
    assert_eq!(
        counts(run(&racing, &root, true, true).expect("removed")),
        (1, 1)
    );
    assert!(guard.path().join("away").is_dir() && !root.exists());

    // Gone once its removal was refused as not empty, before it is listed
    // again: the removal stops, and the folder is left where it went.
    let (guard, root) = tree(&["sub/", "sub/a.temp"]);
    let (sub, away) = (root.join("sub"), guard.path().join("away"));
    let mut staged = false;
    let racing = Faulty::new(backend).on(move |op, name| {
        if op == Op::Rmdir && name == "sub" && !staged {
            staged = true;
            fs::rename(&sub, &away).expect("move the folder away");
            return Some(error(io::ErrorKind::DirectoryNotEmpty));
        }
        None
    });
    let result = run(&racing, &root, true, true);
    assert!(stopped_as_moved_after(&result, (0, 1)), "{result:?}");
    assert!(guard.path().join("away").is_dir());

    // The look itself fails, at the target's level or at a folder's, as the
    // second file is about to go: the removal stops, naming that level. The
    // first look at "t" after the first deletion is the chain's; at "sub",
    // the second (the first examines it as an entry of t).
    for (level, nth) in [("t", 1), ("sub", 2)] {
        let (_guard, root) = tree(&["a.temp", "sub/", "sub/b.temp"]);
        let (mut unlinked, mut seen) = (false, 0);
        let failing = Faulty::new(backend).on(move |op, name| {
            unlinked |= op == Op::Unlink;
            if unlinked && op == Op::StatAt && name == level {
                seen += 1;
                if seen == nth {
                    return Some(error(io::ErrorKind::PermissionDenied));
                }
            }
            None
        });
        let result = run(&failing, &root, true, true);
        let shown = if level == "t" {
            root.clone()
        } else {
            root.join(level)
        };
        assert!(
            matches!(&result, Err(JetsamError::Incomplete { removed, source })
                if counts(*removed) == (0, 1)
                    && matches!(&**source, JetsamError::Io { path, source }
                        if *path == shown && source.kind() == io::ErrorKind::PermissionDenied)),
            "{level}: {result:?}"
        );
    }
}

/// Folders that leave their place stop a removal that looks at its chain:
/// the path-based backend everywhere, and the descriptor backend of Unix.
#[test]
fn folders_that_leave_their_place_stop_the_removal() {
    folders_leaving_their_place(PortableBackend);
    #[cfg(unix)]
    folders_leaving_their_place(FdBackend);
}

/// The gap that the Python package's model found: a folder moved out of the
/// tree before the walk entered one of its subfolders, and a document
/// written into that subfolder where it now lies. Looking at the folder
/// alone, the walk would empty the subfolder there (a junk folder, whose
/// every file is junk); looking at the whole chain, it finds the folder
/// above gone before it deletes anything there. The same when the folder is
/// replaced by another, and when it is moved while the walk is already in
/// its subfolder (after a first file of it went, in its place).
///
/// Run against the backends that do not pin their folders, as
/// [`folders_leaving_their_place`] is.
fn subfolders_of_moved_folders<B: Backend + Copy>(backend: B) {
    for (moment, replaced) in [
        // Just before the walk opens the subfolder in the removal (the first
        // opening is the check's).
        ((Op::OpenDirAt, "@eaDir", 2), false),
        ((Op::OpenDirAt, "@eaDir", 2), true),
        // Once the walk is in the subfolder, a file of it gone, as it looks
        // at the next (the first look at it is the check's).
        ((Op::StatAt, "b.jpg", 2), false),
    ] {
        let (guard, root) = tree(&[
            "sub/",
            "sub/@eaDir/",
            "sub/@eaDir/a.jpg",
            "sub/@eaDir/b.jpg",
        ]);
        let outside = guard.path().join("outside");
        fs::create_dir(&outside).expect("create the folder outside");
        let (sub, moved) = (root.join("sub"), outside.join("Project"));
        let (op, wanted, nth) = moment;
        let mut seen = 0;
        let racing = Faulty::new(backend).on(move |current, name| {
            if current == op && name == wanted {
                seen += 1;
                if seen == nth {
                    fs::rename(&sub, &moved).expect("move the folder out of the tree");
                    if replaced {
                        fs::create_dir(&sub).expect("another folder under its name");
                    }
                    fs::write(moved.join("@eaDir").join("report.docx"), b"VICTIM REPORT")
                        .expect("a program writes into the subfolder where it lies");
                }
            }
            None
        });
        let result = run(&racing, &root, true, true);
        let lies = outside.join("Project").join("@eaDir");
        assert_eq!(
            fs::read(lies.join("report.docx")).expect("the document outside the tree stays"),
            b"VICTIM REPORT",
            "{moment:?} {replaced}: {result:?}"
        );
        assert!(
            lies.join("b.jpg").exists(),
            "{moment:?} {replaced}: the junk where it went stays ({result:?})"
        );
    }
}

/// Subfolders of folders moved out of the tree are never emptied where they
/// lie: the path-based backend everywhere, and the descriptor backend of
/// Unix.
#[test]
fn subfolders_of_moved_folders_are_never_emptied() {
    subfolders_of_moved_folders(PortableBackend);
    #[cfg(unix)]
    subfolders_of_moved_folders(FdBackend);
}

/// The same gap through the descriptor backend, which follows the folder
/// and its subfolder wherever they are moved: the walk finds the folder
/// above gone, or replaced, before its first deletion in the subfolder, and
/// stops at once, nothing removed.
#[cfg(unix)]
#[test]
fn subfolders_of_moved_folders_stop_the_descriptor_backend() {
    for replaced in [false, true] {
        let (guard, root) = tree(&["sub/", "sub/@eaDir/", "sub/@eaDir/a.jpg"]);
        let (sub, moved) = (root.join("sub"), guard.path().join("Project"));
        let mut opens = 0;
        let racing = Faulty::new(FdBackend).on(move |op, name| {
            if op == Op::OpenDirAt && name == "@eaDir" {
                opens += 1;
                if opens == 2 {
                    fs::rename(&sub, &moved).expect("move the folder out of the tree");
                    if replaced {
                        fs::create_dir(&sub).expect("another folder under its name");
                    }
                }
            }
            None
        });
        let result = run(&racing, &root, true, true);
        assert!(stopped_as_moved_at_once(&result), "{replaced}: {result:?}");
        assert!(guard.path().join("Project/@eaDir/a.jpg").exists());
    }
}

/// A folder replaced under its name before its describers are looked at
/// again stops the descriptor backend's removal.
#[cfg(unix)]
#[test]
fn replaced_folders_stop_the_descriptor_backend_at_the_describers() {
    let (guard, root) = tree(&["sub/", "sub/a.temp", "sub/.DS_Store"]);
    let sub = root.join("sub");
    let away = guard.path().join("away");
    let racing = Faulty::new(FdBackend).on(move |op, name| {
        if op == Op::Unlink && name == "a.temp" && !away.exists() {
            fs::rename(&sub, &away).expect("move the folder away");
            fs::create_dir(&sub).expect("another folder under its name");
        }
        None
    });
    let result = run(&racing, &root, true, true);
    assert!(stopped_as_moved(&result), "{result:?}");
    assert!(guard.path().join("away").join(".DS_Store").exists());
}

/// The looks at the chain of folders, counted in the removal: one look by
/// name per level of the chain for each deletion, and for each folder's
/// removal, where the backend does not pin its folders; none at all where
/// it does (the one look at `sub` left is its examination as an entry).
fn chain_looks<B: Backend>(backend: B) {
    let (_guard, root) = tree(&["a.temp", "sub/", "sub/b.temp", "sub/c.temp"]);
    let looks = std::rc::Rc::new(RefCell::new((0_usize, 0_usize)));
    let counted = std::rc::Rc::clone(&looks);
    let mut opens_of_target = 0;
    let pins = backend.pins_folders();
    let counting = Faulty::new(backend).on(move |op, name| {
        if op == Op::OpenDirAt && name == "t" {
            opens_of_target += 1;
        }
        // The removal begins with the second opening of the target.
        if op == Op::StatAt && opens_of_target == 2 {
            let mut looked = counted.borrow_mut();
            if name == "t" {
                looked.0 += 1;
            } else if name == "sub" {
                looked.1 += 1;
            }
        }
        None
    });
    assert_eq!(
        counts(run(&counting, &root, true, true).expect("removed")),
        (2, 3)
    );
    // Not pinned: a.temp (1 look: t), b.temp and c.temp (2 each: t, sub),
    // sub's removal (t, then sub) and t's (t), and sub's examination.
    let expected = if pins { (0, 1) } else { (5, 4) };
    assert_eq!(*looks.borrow(), expected, "pins: {pins}");
}
both_backends!(
    /// Each way of keeping folders in place makes the looks it should.
    chains_are_looked_at_only_where_folders_are_not_pinned => chain_looks
);

/// What takes a folder's place once its removal is refused, in
/// [`reopenings`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Instead {
    /// Nothing: the folder is moved away.
    Nothing,
    /// Another, empty folder.
    Folder,
    /// A file.
    File,
}

/// A folder whose removal is refused as not empty is opened again by name,
/// to be listed anew, its own handle having been given up for the removal:
/// what opens must be the folder walked. Gone, replaced by another folder
/// (where identities are known) or by a file, the removal stops ([`MOVED`]),
/// whichever way the backend keeps its folders in place; a failure to open
/// it, or to read what opened, is reported for the folder.
fn reopenings<B: Backend + Copy>(backend: B) {
    for instead in [Instead::Nothing, Instead::Folder, Instead::File] {
        let (guard, root) = tree(&["sub/", "sub/a.temp"]);
        let (sub, away) = (root.join("sub"), guard.path().join("away"));
        let mut staged = false;
        let racing = Faulty::new(backend).on(move |op, name| {
            if op == Op::Rmdir && name == "sub" && !staged {
                staged = true;
                fs::rename(&sub, &away).expect("move the folder away");
                match instead {
                    Instead::Nothing => {}
                    Instead::Folder => fs::create_dir(&sub).expect("another folder"),
                    Instead::File => fs::write(&sub, b"").expect("a file"),
                }
                return Some(error(io::ErrorKind::DirectoryNotEmpty));
            }
            None
        });
        let result = run(&racing, &root, true, true);
        if instead != Instead::Folder || reports_inodes(&backend) {
            assert!(
                stopped_as_moved_after(&result, (0, 1)),
                "{instead:?}: {result:?}"
            );
        }
        assert!(guard.path().join("away").is_dir(), "{instead:?}");
    }

    // The opening fails (the third opening of sub: the check's, the
    // removal's, then this one), or the status of what opened cannot be
    // read (the status of every folder opened is read once, so the first
    // read after the refusal is the reopened folder's).
    for op in [Op::OpenDirAt, Op::StatDir] {
        let (_guard, root) = tree(&["sub/", "sub/a.temp"]);
        let (mut refused, mut opens) = (false, 0);
        let failing = Faulty::new(backend).on(move |current, name| {
            if current == Op::OpenDirAt && name == "sub" {
                opens += 1;
            }
            if current == Op::Rmdir && name == "sub" && !refused {
                refused = true;
                return Some(error(io::ErrorKind::DirectoryNotEmpty));
            }
            let reopening = refused && current == op && (op == Op::StatDir || opens == 3);
            reopening.then(|| error(io::ErrorKind::PermissionDenied))
        });
        let result = run(&failing, &root, true, true);
        assert!(
            matches!(&result, Err(JetsamError::Incomplete { removed, source })
                if counts(*removed) == (0, 1)
                    && matches!(&**source, JetsamError::Io { path, source }
                        if path.ends_with("sub") && source.kind() == io::ErrorKind::PermissionDenied)),
            "{op:?}: {result:?}"
        );
    }
}
both_backends!(
    /// Folders refused as not empty are opened again, and must be the ones
    /// walked.
    refused_folders_are_reopened_as_themselves => reopenings
);

/// A folder that cannot be opened because another program holds it in a
/// way that the walk's pinning cannot share (the refusal that a pinning
/// backend makes of it) is the refusal that another program's handle
/// causes, with its own reason: the parent of the target, the target in
/// either phase, a subfolder, and a folder opened again after its removal
/// was refused (then after something was removed). A busy device of Unix
/// (`EBUSY`, which a FUSE file system may return) is no such refusal, and is
/// reported as it came (finding WALK-9 of the final review of the Windows
/// engines).
fn folders_held_by_others<B: Backend + Copy>(backend: B) {
    for plain in [false, true] {
        for (op, name, nth, refused, shown) in [
            (Op::OpenDir, "", 1, false, ".."),
            (Op::OpenDirAt, "t", 1, false, ""),
            (Op::OpenDirAt, "t", 2, false, ""),
            (Op::OpenDirAt, "sub", 1, false, "sub"),
            (Op::OpenDirAt, "sub", 3, true, "sub"),
        ] {
            let (_guard, root) = tree(&["sub/", "sub/a.temp"]);
            let (mut seen, mut rmdirs) = (0, 0);
            let held = Faulty::new(backend).on(move |current, current_name| {
                if refused && current == Op::Rmdir && current_name == "sub" {
                    rmdirs += 1;
                    if rmdirs == 1 {
                        return Some(error(io::ErrorKind::DirectoryNotEmpty));
                    }
                }
                if current == op && (name.is_empty() || current_name == name) {
                    seen += 1;
                    if seen == nth {
                        return Some(if plain {
                            io::Error::from_raw_os_error(16)
                        } else {
                            refused_as(io::ErrorKind::ResourceBusy, IN_USE)
                        });
                    }
                }
                None
            });
            let result = run(&held, &root, true, true);
            let expected = match shown {
                "" => root.clone(),
                ".." => root.parent().expect("a parent").to_path_buf(),
                entry => root.join(entry),
            };
            let refusal = match &result {
                Err(JetsamError::Incomplete { source, .. }) if refused => &**source,
                Err(error) if !refused => error,
                other => panic!("{op:?} {name:?} #{nth}: {other:?}"),
            };
            assert!(
                matches!(refusal, JetsamError::Io { path, source }
                if *path == expected
                    && if plain {
                        source.raw_os_error() == Some(16)
                    } else {
                        source.kind() == io::ErrorKind::ResourceBusy
                            && source.to_string() == "another program holds it open in a way that the removal cannot share (a console's current folder, for example)"
                    }),
                "{plain} {op:?} {name:?} #{nth}: {result:?}"
            );
        }
    }
}
both_backends!(
    /// Folders held by other programs are refused as in use.
    folders_held_by_other_programs_are_in_use => folders_held_by_others
);

/// The layout of finding RA5: a tree `t` inside an item of a volume's
/// Trash, a tree `t` in a folder that is not, and a link `door` that leads
/// to the Trash item. Returns the guard, the path through the link, the
/// Trash item and the other folder.
fn trash_behind_a_link() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    let guard = tempfile::tempdir().expect("a temporary directory");
    let item = guard.path().join(".Trashes").join("501").join("item");
    let benign = guard.path().join("benign");
    for folder in [&item, &benign] {
        fs::create_dir_all(folder.join("t")).expect("create a tree");
        fs::write(folder.join("t").join("x.temp"), b"restorable").expect("a junk file");
    }
    let door = guard.path().join("door");
    directory_link(&door, &item);
    let target = door.join("t");
    (guard, target, item, benign)
}

/// Finding RA5, on every backend: whether the target lies inside an unsafe
/// folder is decided on the very folder opened as its parent. A link on the
/// way, re-pointed elsewhere or removed just after that folder was opened,
/// never lets a removal run inside the Trash: the handle-based backends
/// read the opened folder's own path back (it lies inside the Trash), and
/// the path-based one finds that the path no longer names what it opened.
fn links_swapped_above_the_target<B: Backend + Copy>(backend: B) {
    for removed in [false, true] {
        let (_guard, target, item, benign) = trash_behind_a_link();
        let door = target.parent().expect("the link").to_path_buf();
        let to_benign = benign.clone();
        let mut swapped = false;
        let racing = Faulty::new(backend).meta(move |op, _, meta| {
            if op == Op::StatDir && !swapped {
                swapped = true;
                remove_directory_link(&door);
                if !removed {
                    directory_link(&door, &to_benign);
                }
            }
            meta
        });
        let result = run(&racing, &target, false, true);
        assert!(
            item.join("t").join("x.temp").exists(),
            "{removed}: a removal ran inside the Trash ({result:?})"
        );
        // Only the path-based backend of Windows, which knows no
        // identities, cannot tell the re-pointed link; it then works on the
        // other folder by path, consistently.
        if removed || reports_inodes(&backend) {
            assert!(result.is_err(), "{removed}: {result:?}");
        }
    }
}
both_backends!(
    /// Links swapped above the target never let a removal into the Trash.
    links_swapped_above_the_target_are_refused => links_swapped_above_the_target
);

/// Where the opened parent's path cannot be read back, its canonical path
/// stands in, and must name the very folder opened; if it cannot be read
/// either, the removal is refused, never decided on the path given.
fn parents_located_by_their_canonical_path<B: Backend + Copy>(backend: B) {
    // The canonical path names the folder opened: the removal goes on.
    let (_guard, root) = tree(&["a.temp"]);
    let unlocated = Faulty::new(backend)
        .on(|op, _| (op == Op::DirPath).then(|| error(io::ErrorKind::Unsupported)));
    assert_eq!(
        counts(run(&unlocated, &root, false, true).expect("removed")),
        (1, 1)
    );

    // Its status cannot be read: refused, as a folder that cannot be
    // located.
    let (_guard, root) = tree(&["a.temp"]);
    let failing = Faulty::new(backend).on(|op, _| {
        matches!(op, Op::DirPath | Op::StatPath).then(|| error(io::ErrorKind::PermissionDenied))
    });
    let result = run(&failing, &root, false, true);
    assert!(
        matches!(&result, Err(JetsamError::Io { path, source })
            if path == &root && source.to_string() == "the folder that holds it cannot be located, so it cannot be shown to lie outside the folders listed as not safe to delete"),
        "{result:?}"
    );
    assert!(root.join("a.temp").exists());

    // It names another folder: refused, as moved or replaced (a backend
    // without identities cannot tell).
    if reports_inodes(&backend) {
        let (_guard, root) = tree(&["a.temp"]);
        let elsewhere = Faulty::new(backend)
            .on(|op, _| (op == Op::DirPath).then(|| error(io::ErrorKind::Unsupported)))
            .meta(|op, _, mut meta| {
                if op == Op::StatPath {
                    meta.inode = meta.inode.map(|inode| inode ^ 1);
                }
                meta
            });
        let result = run(&elsewhere, &root, false, true);
        assert!(stopped_as_moved(&result), "{result:?}");
        assert!(root.join("a.temp").exists());
    }

    // The parent itself is moved away once opened: its canonical path
    // cannot be had, and the removal is refused (or, for the path-based
    // backend, the parent can no longer be read at all). A backend that
    // really pins its folders (Windows) holds the parent so that it cannot
    // be moved at all (a sharing violation, or access denied): the removal
    // then goes on, in the parent where it stays.
    let (guard, root) = tree(&["a.temp"]);
    let parent = root.parent().expect("a parent").join("p");
    fs::create_dir(&parent).expect("create a parent");
    let inner = parent.join("t");
    fs::rename(&root, &inner).expect("move the tree into it");
    let away = guard.path().join("p-away");
    let from = parent.clone();
    let mut moved = false;
    let pinned = std::rc::Rc::new(std::cell::Cell::new(None));
    let refusal = std::rc::Rc::clone(&pinned);
    let vanishing = Faulty::new(backend)
        .on(|op, _| (op == Op::DirPath).then(|| error(io::ErrorKind::Unsupported)))
        .meta(move |op, _, meta| {
            if op == Op::StatDir && !moved {
                moved = true;
                if let Err(refused) = fs::rename(&from, &away) {
                    refusal.set(Some(refused.raw_os_error()));
                }
            }
            meta
        });
    let result = run(&vanishing, &inner, false, true);
    if let Some(code) = pinned.get() {
        assert!(matches!(code, Some(32 | 5)), "{code:?}");
        assert_eq!(counts(result.expect("removed")), (1, 1));
        assert!(parent.is_dir() && !inner.exists());
    } else {
        assert!(matches!(result, Err(JetsamError::Io { .. })), "{result:?}");
        assert!(
            guard
                .path()
                .join("p-away")
                .join("t")
                .join("a.temp")
                .exists()
        );
    }
}
both_backends!(
    /// Parents are located by their canonical path where need be.
    parents_are_located_by_their_canonical_path => parents_located_by_their_canonical_path
);

/// A folder that carries named data streams is refused, wherever it is in
/// the tree and whatever its name (junk folders included), before anything
/// is removed; a failure to ask is reported. Staged, because only Windows
/// has named streams (the Windows tests stage real ones).
fn named_streams_scenario<B: Backend + Copy>(backend: B) {
    for (spec, recursive, streamed) in [
        (&["a.temp"][..], false, 1),
        (&["a.temp", "sub/", "sub/b.temp"][..], true, 2),
        (&["a.temp", "@eaDir/", "@eaDir/x.jpg"][..], false, 2),
    ] {
        let (_guard, root) = tree(spec);
        let mut asked = 0;
        let streams = Faulty::new(backend).streams(move |named| {
            asked += 1;
            named || asked == streamed
        });
        let result = run(&streams, &root, recursive, true);
        let expected = if streamed == 1 {
            root.clone()
        } else {
            root.join(spec[1].trim_end_matches('/'))
        };
        assert!(
            matches!(&result, Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::NamedStreams })
                if path == &expected),
            "{spec:?}: {result:?}"
        );
        assert!(root.join("a.temp").exists(), "{spec:?}: nothing removed");
    }
    // Streams that appear on a folder after the check stop its removal
    // before the folder goes: the third question is the one that comes just
    // before the folder is removed.
    let (_guard, root) = tree(&["a.temp"]);
    let mut asked = 0;
    let late = Faulty::new(backend).streams(move |named| {
        asked += 1;
        named || asked == 3
    });
    let result = run(&late, &root, false, true);
    assert!(
        matches!(&result, Err(JetsamError::Incomplete { source, .. })
            if matches!(&**source, JetsamError::ContainsNonJunk { reason: NonJunkReason::NamedStreams, .. })),
        "{result:?}"
    );
    assert!(root.exists());
    let (_guard, root) = tree(&["a.temp"]);
    let failing = Faulty::new(backend)
        .on(|op, _| (op == Op::Streams).then(|| error(io::ErrorKind::PermissionDenied)));
    assert!(matches!(
        run(&failing, &root, false, true),
        Err(JetsamError::Io { .. })
    ));
}
both_backends!(
    /// Folders with named data streams are refused.
    folders_with_named_streams_are_refused => named_streams_scenario
);

#[cfg(unix)]
mod unix {
    //! Scenarios that need real Unix links, special files and permissions.

    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use super::*;

    /// Symbolic links are never junk, and a link is not a directory.
    fn links<B: Backend>(backend: B) {
        let (_guard, root) = tree(&["real/", "link.temp -> real"]);
        assert!(matches!(
            run(&backend, &root, true, true),
            Err(JetsamError::ContainsNonJunk {
                reason: NonJunkReason::NotRegular(FileKind::Symlink),
                ..
            })
        ));
        let (_guard, root) = tree(&["real/", "alias -> real"]);
        assert!(matches!(
            run(&backend, &root.join("alias"), true, true),
            Err(JetsamError::NotADirectory {
                kind: FileKind::Symlink,
                ..
            })
        ));
        assert!(root.join("real").exists());
    }
    both_backends!(
        /// Links block removals and are not targets.
        links_are_never_followed => links
    );

    /// A symbolic link is never junk, not even inside a junk directory.
    fn links_in_junk_directories<B: Backend>(backend: B) {
        let (_guard, root) = tree(&["real/", "@eaDir/", "@eaDir/link -> ../real"]);
        assert!(matches!(
            run(&backend, &root, true, true),
            Err(JetsamError::ContainsNonJunk {
                reason: NonJunkReason::NotRegular(FileKind::Symlink),
                ..
            })
        ));
        // A link named like a junk directory is a link, not the directory.
        let (_guard, root) = tree(&["real/", "@eaDir -> real"]);
        assert!(matches!(
            run(&backend, &root, true, true),
            Err(JetsamError::ContainsNonJunk {
                reason: NonJunkReason::NotRegular(FileKind::Symlink),
                ..
            })
        ));
    }
    both_backends!(
        /// Links inside or named like junk directories are refused.
        links_and_junk_directories => links_in_junk_directories
    );

    /// A named pipe or a socket blocks the removal.
    fn pipes<B: Backend>(backend: B) {
        let (_guard, root) = tree(&[]);
        let status = Command::new("mkfifo")
            .arg(root.join("p.temp"))
            .status()
            .expect("run mkfifo");
        assert!(status.success());
        assert!(matches!(
            run(&backend, &root, false, true),
            Err(JetsamError::ContainsNonJunk {
                reason: NonJunkReason::NotRegular(FileKind::Fifo),
                ..
            })
        ));
        let (_guard, root) = tree(&[]);
        let _listener =
            std::os::unix::net::UnixListener::bind(root.join("s.temp")).expect("bind a socket");
        assert!(matches!(
            run(&backend, &root, false, true),
            Err(JetsamError::ContainsNonJunk {
                reason: NonJunkReason::NotRegular(FileKind::Socket),
                ..
            })
        ));
    }
    both_backends!(
        /// Named pipes and sockets block removals.
        pipes_and_sockets_block_removal => pipes
    );

    /// Both backends read the kinds of devices, which no test tree can hold
    /// (creating a device needs the superuser), straight from /dev.
    fn devices<B: Backend>(backend: B) {
        let dev = backend.open_dir(Path::new("/dev")).expect("open /dev");
        let null = backend
            .stat_at(&dev, OsStr::new("null"))
            .expect("stat /dev/null");
        assert_eq!(null.kind, FileKind::CharDevice);
        let block = backend
            .list(&dev)
            .expect("list /dev")
            .into_iter()
            .find_map(|name| {
                backend
                    .stat_at(&dev, &name)
                    .ok()
                    .filter(|meta| meta.kind == FileKind::BlockDevice)
            });
        // Some containers have no block device at all.
        if let Some(meta) = block {
            assert_eq!(meta.kind, FileKind::BlockDevice);
        }
    }
    both_backends!(
        /// Devices are recognised by both backends.
        devices_are_recognised => devices
    );

    /// A subdirectory this process may not modify: both backends ask the
    /// kernel beforehand (`access`, through the folder's handle or by its
    /// path), and refuse before removing anything, the system's own words
    /// naming the folder.
    #[test]
    fn unwritable_subdirectories() {
        if FdBackend.effective_uid() == Some(0) {
            return; // The superuser ignores permissions.
        }
        let (_guard, root) = tree(&["a.temp", "sub/", "sub/b.temp"]);
        let sub = root.join("sub");
        // sub becomes read-only: its entries cannot be removed.
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o555)).expect("chmod 555");
        let fd = run(&FdBackend, &root, true, true);
        let portable = run(&PortableBackend, &root, true, true);
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        for refused in [&fd, &portable] {
            assert!(
                matches!(refused, Err(JetsamError::Io { path, source }) if path == &sub && source.kind() == io::ErrorKind::PermissionDenied),
                "{refused:?}"
            );
        }
        assert!(root.join("a.temp").exists(), "nothing removed");
        assert!(root.join("sub/b.temp").exists());
    }

    /// A file marked immutable with chflags is predicted to be refused, and
    /// nothing is removed.
    #[cfg(target_os = "macos")]
    #[test]
    fn immutable_files_are_predicted() {
        let (_guard, root) = tree(&["a.temp", "b.temp"]);
        let locked = root.join("b.temp");
        let flag = |value: &str| {
            Command::new("chflags")
                .arg(value)
                .arg(&locked)
                .status()
                .expect("run chflags")
                .success()
        };
        // chflags uchg makes b.temp immutable; both backends read the flag from
        // stat on macOS and refuse before removing a.temp. The flag is cleared
        // again before any assertion can fail, so the tree can be cleaned up.
        assert!(flag("uchg"));
        let fd = run(&FdBackend, &root, false, true);
        let portable = run(&PortableBackend, &root, false, true);
        assert!(flag("nouchg"));
        for result in [fd, portable] {
            assert!(
                matches!(&result, Err(JetsamError::Io { source, .. }) if source.kind() == io::ErrorKind::PermissionDenied),
                "{result:?}"
            );
        }
        assert!(root.join("a.temp").exists());
    }

    /// Finding WALK-8 of the final review of the Windows engines: a parent
    /// of the target marked immutable is refused in the words of the
    /// prediction ("its directory is marked immutable or append-only",
    /// `PermissionDenied`), as the Python package refuses it, never as the
    /// bare `EPERM` of the access check that the flag causes; nothing is
    /// removed.
    #[cfg(target_os = "macos")]
    #[test]
    fn immutable_parents_are_predicted() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let parent = guard.path().join("p");
        let target = parent.join("target");
        fs::create_dir_all(&target).expect("create the tree");
        fs::write(target.join("a.temp"), b"").expect("a junk file");
        let flag = |value: &str| {
            Command::new("chflags")
                .arg(value)
                .arg(&parent)
                .status()
                .expect("run chflags")
                .success()
        };
        assert!(flag("uchg"));
        let fd = run(&FdBackend, &target, false, true);
        let portable = run(&PortableBackend, &target, false, true);
        assert!(flag("nouchg"));
        for result in [fd, portable] {
            assert!(
                matches!(&result, Err(JetsamError::Io { path, source })
                    if path == &target
                        && source.kind() == io::ErrorKind::PermissionDenied
                        && source.to_string() == "its directory is marked immutable or append-only"),
                "{result:?}"
            );
        }
        assert!(target.join("a.temp").exists());
    }

    /// An access control list that denies the deletion of a file, or of
    /// every entry of its directory, is predicted to refuse the removal, and
    /// nothing is removed. macOS puts such a list on ~/Desktop by default.
    #[cfg(target_os = "macos")]
    #[test]
    fn access_control_lists_are_predicted() {
        for (entry, rule) in [
            ("b.temp", "everyone deny delete"),
            ("sub", "everyone deny delete_child"),
        ] {
            let (_guard, root) = tree(&["a.temp", "b.temp", "sub/", "sub/c.temp"]);
            let target = root.join(entry);
            let acl = |action: &str| {
                Command::new("chmod")
                    .arg(action)
                    .arg(rule)
                    .arg(&target)
                    .status()
                    .expect("run chmod")
                    .success()
            };
            // The list is removed again before any assertion can fail, so the
            // tree can be cleaned up.
            assert!(acl("+a"), "{entry}");
            let fd = run(&FdBackend, &root, true, true);
            let portable = run(&PortableBackend, &root, true, true);
            assert!(acl("-a"), "{entry}");
            for result in [fd, portable] {
                assert!(
                    matches!(&result, Err(JetsamError::Io { source, .. }) if source.kind() == io::ErrorKind::PermissionDenied),
                    "{entry}: {result:?}"
                );
            }
            assert!(root.join("a.temp").exists(), "{entry}: nothing removed");
        }
    }
}

#[cfg(windows)]
mod windows {
    //! Scenarios that need real Windows junctions, symbolic links, file
    //! attributes, access control lists, data streams, sharing modes and
    //! names, the attack of finding C2 of the hostile review of 30th
    //! November 2026, staged against the handle-based backend on a local
    //! volume and through a network share (the computer's own administrative
    //! share, `\\localhost\C$`), and the findings of the review of the Windows
    //! engines that only a real Windows system can show.
    //!
    //! Junctions need no privilege (`mklink /J`), so every test that uses
    //! one runs everywhere and fails loudly if one cannot be made. Symbolic
    //! links need developer mode or administrator rights, the administrative
    //! share needs the server service, and 8.3 short names a volume that
    //! makes them: a test that cannot stage its case **fails**, saying why,
    //! unless the environment variable `JETSAM_ALLOW_SKIP` names that case
    //! (`links`, `smb`, `short-names`, separated by commas), when it says
    //! that it skipped it and passes without it (see [`unstaged`]; finding
    //! TP6 of the final review: such tests returned early and were reported
    //! "ok" though they had proven nothing).

    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsHandle as _;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::remove_empty::backend::{
        BEING_DELETED, LINGERING, LOADED, WAITED, refusal as refusal_of,
    };
    use crate::remove_empty::windows::system::journal::{self, Call};
    use crate::remove_empty::windows::system::{images, oplocks};

    /// Fails the test, saying `why` its case `case` cannot be staged here,
    /// unless the environment variable `JETSAM_ALLOW_SKIP` names that case,
    /// when it says so on the standard error and returns, so that the
    /// caller can skip the case. A test that cannot stage what it claims to
    /// test is never reported as a pass that proved it (finding TP6 of the
    /// final review).
    fn unstaged(case: &str, why: &dyn std::fmt::Display) {
        let allowed = std::env::var("JETSAM_ALLOW_SKIP").unwrap_or_default();
        assert!(
            allowed.split(',').any(|named| named.trim() == case),
            "{why}: this test cannot stage its case here; set JETSAM_ALLOW_SKIP={case} to skip it knowingly"
        );
        eprintln!("skipped, as JETSAM_ALLOW_SKIP allows: {why}");
    }

    /// Creates a junction at `link` to the directory `target`, and checks
    /// that the standard library sees it as the walk must (a symbolic link).
    /// Panics if it cannot: every caller depends on it.
    pub(super) fn junction(link: &Path, target: &Path) {
        let output = Command::new("cmd")
            .arg("/c")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .output()
            .expect("run cmd");
        assert!(
            output.status.success(),
            "mklink /J {}: {}{}",
            link.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            fs::symlink_metadata(link)
                .expect("the junction")
                .file_type()
                .is_symlink(),
            "{} is a junction",
            link.display()
        );
    }

    /// Creates a symbolic link at `link` to the directory or file `target`.
    /// Where this process may not create one (without developer mode or
    /// administrator rights), fails the test, unless `JETSAM_ALLOW_SKIP`
    /// names `links`, when it returns false (see [`unstaged`]).
    fn symbolic_link(link: &Path, target: &Path, directory: bool) -> bool {
        let made = if directory {
            std::os::windows::fs::symlink_dir(target, link)
        } else {
            std::os::windows::fs::symlink_file(target, link)
        };
        match made {
            Ok(()) => true,
            Err(error) => {
                unstaged(
                    "links",
                    &format!("symbolic links cannot be created here ({error})"),
                );
                false
            }
        }
    }

    /// Sets or clears the read-only attribute of the file or folder `path`.
    #[allow(
        clippy::permissions_set_readonly_false,
        reason = "on Windows this clears the read-only attribute and nothing else"
    )]
    fn set_read_only(path: &Path, read_only: bool) {
        let mut permissions = fs::metadata(path).expect("metadata").permissions();
        permissions.set_readonly(read_only);
        fs::set_permissions(path, permissions).expect("set the read-only attribute");
    }

    /// Runs `icacls` on `path` with `arguments`, and panics if it fails.
    fn icacls(path: &Path, arguments: &[&str]) {
        let output = Command::new("icacls")
            .arg(path)
            .args(arguments)
            .output()
            .expect("run icacls");
        assert!(
            output.status.success(),
            "icacls {} {arguments:?}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stdout)
        );
    }

    /// The name made of the UTF-16 units `units` followed by `rest`.
    fn wide_name(units: &[u16], rest: &str) -> OsString {
        let mut all = units.to_vec();
        all.extend(rest.encode_utf16());
        OsString::from_wide(&all)
    }

    /// The files of the folder outside the tree that the attack aims at,
    /// with their contents: the same names as the junk inside the tree.
    const VICTIM: [(&str, &str); 3] = [
        ("a.jpg", "victim a"),
        ("thesis.docx", "victim thesis"),
        ("bait/x.jpg", "victim x"),
    ];

    /// Builds the tree of the attack: `t/@eaDir` holding `a.jpg`,
    /// `thesis.docx` and `bait/x.jpg` (junk whatever their names, being
    /// inside a junk folder), and beside the tree a folder `victim` holding
    /// files of the same names, which are no part of the tree. Returns the
    /// guard, the tree and the victim folder.
    fn attack_tree() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let (guard, root) = tree(&[
            "@eaDir/",
            "@eaDir/a.jpg",
            "@eaDir/thesis.docx",
            "@eaDir/bait/",
            "@eaDir/bait/x.jpg",
        ]);
        let victim = guard.path().join("victim");
        fs::create_dir_all(victim.join("bait")).expect("create the victim folder");
        for (name, content) in VICTIM {
            fs::write(victim.join(name), content).expect("a file of the victim");
        }
        (guard, root, victim)
    }

    /// Whether every file of the victim folder is still there, unchanged.
    fn victim_intact(victim: &Path) -> bool {
        VICTIM.iter().all(|(name, content)| {
            fs::read_to_string(victim.join(name)).is_ok_and(|read| read == *content)
        })
    }

    /// What became of the swap that [`swap_at`] attempts.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Swap {
        /// Its moment has not come.
        Pending,
        /// The junk folder was moved out of the tree, and a junction to the
        /// victim's folder put in its place.
        Staged,
        /// The junk folder could not be moved: the walk held it, pinned
        /// (the error of the move, a sharing violation or access denied).
        Pinned(Option<i32>),
    }

    /// A hook that, just before the `nth` call (counting from 1) of `op` on
    /// `name`, swaps the junk folder `t/@eaDir` for a junction to `victim`,
    /// as an attacker who may write to the tree can: the folder is renamed
    /// out of the tree, and a junction takes its name. The hook then checks
    /// that the path the tree had now leads outside it, so that the attack is
    /// known to be staged, not merely attempted. Where the walk holds the
    /// folder at that moment, it is pinned, and cannot be moved: the swap is
    /// refused, and what became of it is told by the cell returned.
    fn swap_at(
        op: Op,
        name: &'static str,
        nth: usize,
        root: &Path,
        victim: &Path,
    ) -> (
        impl FnMut(Op, &OsStr) -> Option<io::Error> + 'static,
        std::rc::Rc<std::cell::Cell<Swap>>,
    ) {
        let junk = root.join("@eaDir");
        let away = root.parent().expect("a parent").join("away");
        let victim = victim.to_path_buf();
        let mut seen = 0;
        let outcome = std::rc::Rc::new(std::cell::Cell::new(Swap::Pending));
        let told = std::rc::Rc::clone(&outcome);
        let hook = move |current, current_name: &OsStr| {
            if current == op && current_name == name {
                seen += 1;
                if seen == nth {
                    if let Err(refused) = fs::rename(&junk, &away) {
                        told.set(Swap::Pinned(refused.raw_os_error()));
                        return None;
                    }
                    junction(&junk, &victim);
                    assert_eq!(
                        fs::read_to_string(junk.join("thesis.docx")).expect("through the junction"),
                        "victim thesis"
                    );
                    told.set(Swap::Staged);
                }
            }
            None
        };
        (hook, outcome)
    }

    /// The moments at which the attack is staged: the operation, the name it
    /// concerns, which call of it (phase 1 makes the first call of each,
    /// phase 2 the second), and whether the walk then holds the junk folder
    /// (pinned, so that it cannot be moved at all).
    const MOMENTS: [(Op, &str, usize, bool); 8] = [
        // Between the phases: phase 2 reopens the target.
        (Op::OpenDirAt, "t", 2, false),
        // Phase 2, before the junk folder is examined again...
        (Op::StatAt, "@eaDir", 2, false),
        // ...between its examination and its opening...
        (Op::OpenDirAt, "@eaDir", 2, false),
        // ...and between its opening and its listing. Phase 1 lists t,
        // @eaDir and bait; phase 2 lists t, lists it again before its first
        // describer (@eaDir is one), then lists @eaDir: the sixth listing.
        (Op::List, "", 6, true),
        // Inside it, after it was opened and listed: before the first file is
        // deleted...
        (Op::Unlink, "a.jpg", 1, true),
        // ...before a subfolder of the listing is examined...
        (Op::StatAt, "bait", 2, true),
        // ...before a file of the listing is examined...
        (Op::StatAt, "thesis.docx", 2, true),
        // ...and once it has been emptied, its handle given up for its
        // removal, before it is removed.
        (Op::Rmdir, "@eaDir", 1, false),
    ];

    /// Whether a swap that the walk's pinning refused was refused as it
    /// should be (a sharing violation, or access denied), with the removal
    /// then finishing untouched (`result`: the three folders and the three
    /// files of the tree).
    fn refused_by_the_pin(swap: Swap, result: &crate::error::Result<RemoveOutcome>) -> bool {
        matches!(swap, Swap::Pinned(Some(32 | 5)))
            && matches!(result, Ok(outcome) if counts(*outcome) == (3, 3))
    }

    /// Finding C2: a junk folder swapped for a junction to a folder outside
    /// the tree, between the phases or between any two operations of phase
    /// 2, never sends the removal outside the tree. While the walk holds the
    /// folder, it is pinned and cannot be moved at all: the swap fails, and
    /// the removal finishes. At every other moment, every handle opened
    /// before the swap still names the original folder, every open after it
    /// opens the junction itself and refuses it, and so the files outside
    /// survive, unchanged; the junction is not removed either, and the
    /// removal fails.
    #[test]
    fn junctions_swapped_in_never_redirect_the_removal() {
        for (op, name, nth, held) in MOMENTS {
            let (_guard, root, victim) = attack_tree();
            let (hook, swap) = swap_at(op, name, nth, &root, &victim);
            let attacked = Faulty::new(WindowsBackend).on(hook);
            let result = run(&attacked, &root, false, true);
            assert!(
                victim_intact(&victim),
                "{op:?} {name:?} #{nth}: files outside the tree were deleted ({result:?})"
            );
            if held {
                assert!(
                    refused_by_the_pin(swap.get(), &result),
                    "{op:?} {name:?} #{nth}: {:?} {result:?}",
                    swap.get()
                );
                continue;
            }
            assert_eq!(swap.get(), Swap::Staged, "{op:?} {name:?} #{nth}");
            assert!(
                result.is_err(),
                "{op:?} {name:?} #{nth}: the removal went through the junction"
            );
            assert!(
                fs::symlink_metadata(root.join("@eaDir"))
                    .expect("the junction stays")
                    .file_type()
                    .is_symlink(),
                "{op:?} {name:?} #{nth}"
            );
        }
    }

    /// The control of the test above: the same attack, staged in the same
    /// way, against the path-based backend, which pins nothing, is staged
    /// (the folder is moved while the walk is in it) and does reach the
    /// folder outside the tree: the file deleted in the instant after the
    /// walk's last look at the chain is the victim's. So the test above
    /// proves the handle-based backend, not a staging that fails to stage
    /// anything. The walk's next look at the chain, before the next
    /// deletion, finds the junction in the folder's place and stops it.
    #[test]
    fn the_attack_reaches_outside_through_paths() {
        let (_guard, root, victim) = attack_tree();
        let (hook, swap) = swap_at(Op::Unlink, "a.jpg", 1, &root, &victim);
        let attacked = Faulty::new(PortableBackend).on(hook);
        let result = run(&attacked, &root, false, true);
        assert_eq!(swap.get(), Swap::Staged);
        assert!(
            !victim.join("a.jpg").exists(),
            "the staging did not reach outside the tree"
        );
        assert!(
            victim.join("thesis.docx").exists() && victim.join("bait/x.jpg").exists(),
            "the next look stopped the removal ({result:?})"
        );
        assert!(stopped_as_moved(&result), "{result:?}");
    }

    /// Junctions are never followed, whether inside the tree, named like a
    /// junk folder (whose files would all be junk), or named as the target;
    /// a junk file outside, which each junction leads to, survives, and so
    /// does every junction.
    fn junctions<B: Backend>(backend: B) {
        for name in ["link", "@eaDir"] {
            let (guard, root) = tree(&[]);
            let outside = guard.path().join("outside");
            fs::create_dir(&outside).expect("create the outside folder");
            fs::write(outside.join("keep.temp"), b"precious").expect("a junk name outside");
            junction(&root.join(name), &outside);
            let result = run(&backend, &root, true, true);
            assert!(
                matches!(
                    &result,
                    Err(JetsamError::ContainsNonJunk {
                        path,
                        reason: NonJunkReason::NotRegular(FileKind::Symlink),
                    }) if path == &root.join(name)
                ),
                "{name}: {result:?}"
            );
            assert!(outside.join("keep.temp").exists(), "{name}");
            assert!(fs::symlink_metadata(root.join(name)).is_ok(), "{name}");
        }
        let guard = tempfile::tempdir().expect("a temporary directory");
        let outside = guard.path().join("outside");
        fs::create_dir(&outside).expect("create the outside folder");
        fs::write(outside.join("keep.temp"), b"precious").expect("a junk name outside");
        let alias = guard.path().join("alias");
        junction(&alias, &outside);
        assert!(matches!(
            run(&backend, &alias, true, true),
            Err(JetsamError::NotADirectory {
                kind: FileKind::Symlink,
                ..
            })
        ));
        assert!(outside.join("keep.temp").exists());
    }
    both_backends!(
        /// Junctions block removals and are not targets.
        junctions_are_never_followed => junctions
    );

    /// A junction given with a trailing separator (`link\`, `link\.`): a
    /// removal takes the junction itself, and refuses it as a link, removing
    /// nothing; a cleaning takes the folder that it leads to, made canonical
    /// (`link\.` too, which Windows reads as `link`: whether a path goes
    /// through its last name is read from the path as given); one that leads
    /// nowhere leads a cleaning nowhere. As the test of Unix in walk.rs,
    /// `links_given_with_a_trailing_separator`.
    #[test]
    fn junctions_given_with_a_trailing_separator() {
        let (_guard, root) = tree(&["real/", "real/a.temp"]);
        junction(&root.join("link"), &root.join("real"));
        let canonical = fs::canonicalize(root.join("real")).expect("canonical");
        for given in ["link\\", "link\\."] {
            let path = root.join(given);
            assert_eq!(
                walk::resolve(&path).expect("resolves").name,
                OsString::from("link"),
                "{given}"
            );
            assert!(
                matches!(
                    crate::check_removable(&path, &Options::new()),
                    Err(JetsamError::NotADirectory {
                        kind: FileKind::Symlink,
                        ..
                    })
                ),
                "{given}"
            );
            let cleaned = walk::resolve_target(&path, walk::Trailing::Directory)
                .expect("resolves")
                .expect("a folder with a parent");
            assert_eq!(cleaned.parent.join(&cleaned.name), canonical, "{given}");
        }
        assert!(root.join("real").join("a.temp").exists());
        junction(&root.join("nowhere"), &root.join("missing"));
        assert!(matches!(
            walk::resolve_target(&root.join("nowhere\\"), walk::Trailing::Directory),
            Err(JetsamError::NotFound(_))
        ));
    }

    /// Symbolic links to a folder or to a file are never followed either,
    /// where this process may create them.
    fn symbolic_links<B: Backend>(backend: B) {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let outside = guard.path().join("outside");
        fs::create_dir(&outside).expect("create the outside folder");
        let keep = outside.join("keep.temp");
        fs::write(&keep, b"precious").expect("a junk name outside");
        for (name, target, directory) in [("dlink", &outside, true), ("f.temp", &keep, false)] {
            let root = guard.path().join(format!("t-{name}"));
            fs::create_dir(&root).expect("create a tree");
            if !symbolic_link(&root.join(name), target, directory) {
                return;
            }
            let result = run(&backend, &root, true, true);
            assert!(
                matches!(
                    &result,
                    Err(JetsamError::ContainsNonJunk {
                        path,
                        reason: NonJunkReason::NotRegular(FileKind::Symlink),
                    }) if path == &root.join(name)
                ),
                "{name}: {result:?}"
            );
            assert!(keep.exists(), "{name}");
            assert!(fs::symlink_metadata(root.join(name)).is_ok(), "{name}");
            if directory {
                assert!(matches!(
                    run(&backend, &root.join(name), true, true),
                    Err(JetsamError::NotADirectory {
                        kind: FileKind::Symlink,
                        ..
                    })
                ));
            }
        }
    }
    both_backends!(
        /// Symbolic links block removals and are not targets.
        symbolic_links_are_never_followed => symbolic_links
    );

    /// Through the operations of the handle-based backend itself, a junction
    /// (and a symbolic link, where one can be made) is reported as a link,
    /// is never entered, and is never deleted, nor is anything through it.
    #[test]
    fn links_are_never_entered_or_deleted() {
        let (guard, root) = tree(&[]);
        let outside = guard.path().join("outside");
        fs::create_dir(&outside).expect("create the outside folder");
        let keep = outside.join("keep.temp");
        fs::write(&keep, b"precious").expect("a junk name outside");
        junction(&root.join("junction"), &outside);
        let mut links = vec![("junction", true)];
        if symbolic_link(&root.join("dlink"), &outside, true)
            && symbolic_link(&root.join("flink.temp"), &keep, false)
        {
            links.extend([("dlink", true), ("flink.temp", false)]);
        }
        let backend = WindowsBackend;
        let dir = backend.open_dir(&root).expect("open the tree");
        for (name, directory) in links {
            let link = OsStr::new(name);
            assert_eq!(
                backend.stat_at(&dir, link).expect(name).kind,
                FileKind::Symlink
            );
            assert!(backend.open_dir_at(&dir, link).is_err(), "{name} entered");
            assert!(
                backend.unlink_at(&dir, link, Identity::UNKNOWN).is_err(),
                "{name} unlinked"
            );
            assert!(
                backend.rmdir_at(&dir, link, Identity::UNKNOWN).is_err(),
                "{name} removed"
            );
            assert!(fs::symlink_metadata(root.join(name)).is_ok(), "{name} gone");
            if directory {
                assert_eq!(
                    backend
                        .open_dir_at(&dir, link)
                        .expect_err("not entered")
                        .kind(),
                    io::ErrorKind::NotADirectory,
                    "{name}"
                );
            }
        }
        assert_eq!(fs::read(&keep).expect("still there"), b"precious");
    }

    /// The kinds that the handle-based backend reads agree with those that
    /// `FileKind::of` reads through the standard library, and identities
    /// are stable: the same directory examined by name and opened has one
    /// identity, and another directory has another.
    #[test]
    fn metadata_agrees_with_the_standard_library() {
        let (guard, root) = tree(&["file.temp", "sub/", "other/"]);
        let outside = guard.path().join("outside");
        fs::create_dir(&outside).expect("create the outside folder");
        junction(&root.join("link"), &outside);
        let backend = WindowsBackend;
        let dir = backend.open_dir(&root).expect("open the tree");
        for name in ["file.temp", "sub", "link"] {
            let meta = backend.stat_at(&dir, OsStr::new(name)).expect(name);
            let std = fs::symlink_metadata(root.join(name)).expect(name);
            assert_eq!(meta.kind, FileKind::of(&std), "{name}");
            assert!(meta.device.is_some() && meta.inode.is_some(), "{name}");
            assert_eq!((meta.mount, meta.owner, meta.sticky), (None, None, false));
        }
        let named = backend.stat_at(&dir, OsStr::new("sub")).expect("sub");
        let child = backend
            .open_dir_at(&dir, OsStr::new("sub"))
            .expect("open sub");
        let opened = backend.stat_dir(&child).expect("sub");
        assert_eq!((named.device, named.inode), (opened.device, opened.inode));
        let other = backend.stat_at(&dir, OsStr::new("other")).expect("other");
        assert_eq!(other.device, named.device);
        assert_ne!(other.inode, named.inode);
        let parent = backend.open_dir(guard.path()).expect("open the parent");
        let tree_by_name = backend.stat_at(&parent, OsStr::new("t")).expect("t");
        let tree_opened = backend.stat_dir(&dir).expect("t");
        assert_eq!(
            (tree_by_name.device, tree_by_name.inode),
            (tree_opened.device, tree_opened.inode)
        );
        assert_eq!(
            backend.stat_dir(&parent).expect("parent").device,
            tree_by_name.device
        );
    }

    /// A read-only file is predicted to refuse its deletion, and nothing is
    /// removed (by both backends); the handle-based deletion itself refuses
    /// it, since the read-only attribute is never ignored.
    fn read_only_files<B: Backend>(backend: B) {
        let (_guard, root) = tree(&["a.temp", "b.temp"]);
        let locked = root.join("b.temp");
        set_read_only(&locked, true);
        let result = run(&backend, &root, false, true);
        let dir = WindowsBackend.open_dir(&root).expect("open the tree");
        let unlink = WindowsBackend.unlink_at(&dir, OsStr::new("b.temp"), Identity::UNKNOWN);
        drop(dir);
        // The attribute is cleared before any assertion can fail, so that
        // the tree can be cleaned up.
        set_read_only(&locked, false);
        assert!(
            matches!(&result, Err(JetsamError::Io { path, source })
                if path == &locked && source.kind() == io::ErrorKind::PermissionDenied),
            "{result:?}"
        );
        assert!(root.join("a.temp").exists(), "nothing removed");
        assert_eq!(
            unlink.expect_err("refused").kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(locked.exists());
    }
    both_backends!(
        /// Read-only files are predicted, and never deleted.
        read_only_files_are_predicted => read_only_files
    );

    /// A read-only folder, inside the tree or as the target, is predicted to
    /// refuse its removal, and nothing is removed.
    fn read_only_folders<B: Backend>(backend: B) {
        for (folder, spec) in [
            ("sub", &["a.temp", "sub/", "sub/c.temp"][..]),
            ("", &["a.temp"][..]),
        ] {
            let (_guard, root) = tree(spec);
            let locked = if folder.is_empty() {
                root.clone()
            } else {
                root.join(folder)
            };
            set_read_only(&locked, true);
            let result = run(&backend, &root, true, true);
            set_read_only(&locked, false);
            assert!(
                matches!(&result, Err(JetsamError::Io { path, source })
                    if path == &locked && source.kind() == io::ErrorKind::PermissionDenied),
                "{folder:?}: {result:?}"
            );
            assert!(root.join("a.temp").exists(), "{folder:?}: nothing removed");
        }
    }
    both_backends!(
        /// Read-only folders are predicted.
        read_only_folders_are_predicted => read_only_folders
    );

    /// The premise of that prediction: the handle-based deletion refuses a
    /// read-only folder, as it refuses a read-only file.
    #[test]
    fn read_only_folders_cannot_be_deleted() {
        let (_guard, root) = tree(&["locked/"]);
        let locked = root.join("locked");
        set_read_only(&locked, true);
        let dir = WindowsBackend.open_dir(&root).expect("open the tree");
        let refused = WindowsBackend.rmdir_at(&dir, OsStr::new("locked"), Identity::UNKNOWN);
        drop(dir);
        set_read_only(&locked, false);
        assert_eq!(
            refused.expect_err("refused").kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(locked.exists());
    }

    /// A folder inside a read-only folder (as Explorer marks Documents,
    /// Pictures and every customised folder) is removed by the handle-based
    /// backend: Windows does not honour the attribute for a folder's
    /// contents, and it stops only the read-only folder's own removal.
    #[test]
    fn read_only_parents_do_not_block() {
        let (_guard, root) = tree(&["inner/", "inner/a.temp"]);
        set_read_only(&root, true);
        let result = run(&WindowsBackend, &root.join("inner"), false, true);
        set_read_only(&root, false);
        assert_eq!(counts(result.expect("removed")), (1, 1));
        assert!(!root.join("inner").exists());
    }

    /// An access control list that denies the deletion of a file (`DELETE`
    /// on the file, and `FILE_DELETE_CHILD` on its folder, which would grant
    /// it otherwise) is predicted, and nothing is removed.
    #[test]
    fn access_control_lists_are_predicted() {
        let (_guard, root) = tree(&["a.temp", "b.temp"]);
        let locked = root.join("b.temp");
        // Everyone (S-1-1-0) is denied the deletion of b.temp, and the
        // deletion of the entries of t; neither entry is inherited by a.temp.
        icacls(&locked, &["/deny", "*S-1-1-0:(D)"]);
        icacls(&root, &["/deny", "*S-1-1-0:(DC)"]);
        let dir = WindowsBackend.open_dir(&root).expect("open the tree");
        let predicted = WindowsBackend.check_deletable(&dir, OsStr::new("b.temp"));
        let allowed = WindowsBackend.check_deletable(&dir, OsStr::new("a.temp"));
        drop(dir);
        let result = run(&WindowsBackend, &root, false, true);
        // The denials are lifted before any assertion can fail, so that the
        // tree can be cleaned up.
        icacls(&root, &["/remove:d", "*S-1-1-0"]);
        icacls(&locked, &["/remove:d", "*S-1-1-0"]);
        assert_eq!(
            predicted.expect_err("denied").kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(allowed.is_ok(), "{allowed:?}");
        assert!(
            matches!(&result, Err(JetsamError::Io { path, source })
                if path == &locked && source.kind() == io::ErrorKind::PermissionDenied),
            "{result:?}"
        );
        assert!(root.join("a.temp").exists(), "nothing removed");
    }

    /// Names that are not valid UTF-16 (unpaired surrogates, which Windows
    /// allows) are judged and removed exactly: a junk one goes, and one that
    /// is not junk is refused under its own name.
    fn unpaired_surrogates<B: Backend>(backend: B) {
        let junk = wide_name(&[u16::from(b'x'), 0xD800], ".temp");
        let (_guard, root) = tree(&[]);
        fs::write(root.join(&junk), b"").expect("a name with an unpaired surrogate");
        assert_eq!(
            counts(run(&backend, &root, false, true).expect("removed")),
            (1, 1)
        );
        let kept = wide_name(&[0xDC00], ".py");
        let (_guard, root) = tree(&["a.temp"]);
        fs::write(root.join(&kept), b"").expect("a name with an unpaired surrogate");
        match run(&backend, &root, false, true) {
            Err(JetsamError::ContainsNonJunk {
                path,
                reason: NonJunkReason::Unlisted,
            }) => assert_eq!(path, root.join(&kept)),
            other => panic!("unexpected {other:?}"),
        }
        assert!(root.join("a.temp").exists() && root.join(&kept).exists());
    }
    both_backends!(
        /// Names that are not valid UTF-16 are handled exactly.
        names_that_are_not_valid_utf16_are_handled => unpaired_surrogates
    );

    /// The handle-based listing returns names exactly as they are stored,
    /// from the first entry on every call, across many batches.
    #[test]
    fn listings_are_exact_and_complete() {
        let (_guard, root) = tree(&[]);
        let mut expected = vec![
            wide_name(&[u16::from(b'x'), 0xD800], ".temp"),
            wide_name(&[0xDC00], ".py"),
        ];
        // A thousand names of 65 characters fill some fifteen batches.
        expected.extend((0..1000).map(|index| OsString::from(format!("{index:0>60}.temp"))));
        for name in &expected {
            fs::write(root.join(name), b"").expect("create a file");
        }
        expected.sort();
        let dir = WindowsBackend.open_dir(&root).expect("open the tree");
        for _ in 0..2 {
            let mut listed = WindowsBackend.list(&dir).expect("listed");
            listed.sort();
            assert_eq!(listed, expected);
        }
        for name in expected.drain(..500) {
            fs::remove_file(root.join(name)).expect("remove a file");
        }
        let mut listed = WindowsBackend.list(&dir).expect("listed again");
        listed.sort();
        assert_eq!(listed, expected);
    }

    /// Names that Win32 would rewrite (a trailing dot or space, which a path
    /// through `CreateFileW` loses) are opened exactly: `b.temp.` is never
    /// taken for `b.temp`, and a junk folder holding such names is removed
    /// whole.
    #[test]
    fn trailing_dots_and_spaces_are_exact() {
        let (_guard, root) = tree(&["b.temp", "@eaDir/"]);
        // A verbatim path (\\?\) reaches the names that Win32 would rewrite.
        let verbatim = fs::canonicalize(&root).expect("a verbatim path");
        fs::write(verbatim.join("b.temp."), b"dot").expect("a name with a trailing dot");
        for name in ["x.jpg.", "y.jpg "] {
            fs::write(verbatim.join("@eaDir").join(name), b"").expect("a rewritten name");
        }
        let backend = WindowsBackend;
        let dir = backend.open_dir(&root).expect("open the tree");
        let plain = backend.stat_at(&dir, OsStr::new("b.temp")).expect("b.temp");
        let dotted = backend
            .stat_at(&dir, OsStr::new("b.temp."))
            .expect("b.temp.");
        assert_ne!(plain.inode, dotted.inode);
        backend
            .unlink_at(&dir, OsStr::new("b.temp."), dotted.identity())
            .expect("unlink b.temp.");
        assert!(!verbatim.join("b.temp.").exists());
        assert!(root.join("b.temp").exists(), "the other file stays");
        drop(dir);
        assert_eq!(
            counts(run(&backend, &root, false, true).expect("removed")),
            (2, 3)
        );
        assert!(!root.exists());
    }

    /// Paths longer than `MAX_PATH` (260 characters): a target reached by
    /// one, and a tree whose depth exceeds it, which every relative open
    /// reaches by a single name.
    fn long_paths<B: Backend>(backend: B) {
        let (_guard, root) = tree(&[]);
        let mut path = root.clone();
        for letter in ['a', 'b', 'c', 'd', 'e'] {
            path.push(letter.to_string().repeat(60));
            fs::create_dir(&path).expect("a level with a long name");
            fs::write(path.join("x.temp"), b"").expect("a junk file");
        }
        assert!(path.as_os_str().len() > 260, "{}", path.display());
        assert_eq!(
            counts(run(&backend, &path, false, true).expect("removed")),
            (1, 1)
        );
        assert_eq!(
            counts(run(&backend, &root, true, true).expect("removed")),
            (5, 4)
        );
        assert!(!root.exists());
    }
    both_backends!(
        /// Long paths are handled.
        long_paths_are_handled => long_paths
    );

    /// The removal of a directory that is not empty is refused by the
    /// disposition itself (`ERROR_DIR_NOT_EMPTY`, finding RS5: no look
    /// afterwards is needed to tell), with the error the walk relists on; an
    /// empty one is refused while this backend holds it (pinned: a sharing
    /// violation, after the brief retry), and goes once that handle is given
    /// up, as the walk gives up its own before every removal; and each
    /// operation reports the kinds and absences it meets as the walk
    /// expects.
    #[test]
    fn handle_operations_report_what_they_meet() {
        let (_guard, root) = tree(&["full/", "full/x.temp", "empty/", "file.temp"]);
        let backend = WindowsBackend;
        let dir = backend.open_dir(&root).expect("open the tree");
        let name = OsStr::new;
        let any = Identity::UNKNOWN;
        let refused = backend
            .rmdir_at(&dir, name("full"), any)
            .expect_err("not empty");
        assert_eq!(refused.kind(), io::ErrorKind::DirectoryNotEmpty);
        assert_eq!(refused.raw_os_error(), Some(145), "{refused}");
        assert!(root.join("full").join("x.temp").exists());
        let held = backend
            .open_dir_at(&dir, name("empty"))
            .expect("open empty");
        let pinned = backend
            .rmdir_at(&dir, name("empty"), any)
            .expect_err("pinned by this backend's own handle");
        assert_eq!(pinned.raw_os_error(), Some(32), "{pinned}");
        drop(held);
        backend
            .rmdir_at(&dir, name("empty"), any)
            .expect("remove empty");
        assert!(!root.join("empty").exists());
        let kind = |result: io::Result<()>| result.expect_err("refused").kind();
        assert_eq!(
            kind(backend.rmdir_at(&dir, name("file.temp"), any)),
            io::ErrorKind::NotADirectory
        );
        assert_eq!(
            kind(backend.unlink_at(&dir, name("full"), any)),
            io::ErrorKind::IsADirectory
        );
        assert_eq!(
            backend
                .open_dir_at(&dir, name("file.temp"))
                .expect_err("a file")
                .kind(),
            io::ErrorKind::NotADirectory
        );
        assert_eq!(
            backend
                .open_dir(&root.join("file.temp"))
                .expect_err("a file")
                .kind(),
            io::ErrorKind::NotADirectory
        );
        for missing in ["missing", "missing.temp"] {
            let missing = name(missing);
            assert_eq!(
                kind(backend.unlink_at(&dir, missing, any)),
                io::ErrorKind::NotFound
            );
            assert_eq!(
                kind(backend.rmdir_at(&dir, missing, any)),
                io::ErrorKind::NotFound
            );
            assert_eq!(
                backend.stat_at(&dir, missing).expect_err("missing").kind(),
                io::ErrorKind::NotFound
            );
            assert_eq!(
                backend
                    .open_dir_at(&dir, missing)
                    .expect_err("missing")
                    .kind(),
                io::ErrorKind::NotFound
            );
            assert!(backend.check_deletable(&dir, missing).is_ok());
        }
        assert_eq!(
            backend
                .open_dir(&root.join("missing"))
                .expect_err("missing")
                .kind(),
            io::ErrorKind::NotFound
        );
        backend
            .unlink_at(&dir, name("file.temp"), any)
            .expect("unlink");
        assert!(!root.join("file.temp").exists());
    }

    /// Names that DOS reserved for devices (`aux.temp`, `CON`) are ordinary
    /// names to an open relative to a directory handle: a junk one is
    /// examined and removed like any other, and one that is not junk is
    /// refused under its own name, not as a device.
    #[test]
    fn device_names_are_ordinary_entries() {
        let (_guard, root) = tree(&["a.temp"]);
        // A verbatim path (\\?\) creates the name as it is, not the device.
        let verbatim = fs::canonicalize(&root).expect("a verbatim path");
        fs::write(verbatim.join("aux.temp"), b"").expect("a name like a device");
        let dir = WindowsBackend.open_dir(&root).expect("open the tree");
        let examined = WindowsBackend
            .stat_at(&dir, OsStr::new("aux.temp"))
            .expect("examined");
        assert_eq!(examined.kind, FileKind::RegularFile);
        assert!(
            WindowsBackend
                .check_deletable(&dir, OsStr::new("aux.temp"))
                .is_ok()
        );
        drop(dir);
        assert_eq!(
            counts(run(&WindowsBackend, &root, false, true).expect("removed")),
            (1, 2)
        );

        let (_guard, root) = tree(&["a.temp"]);
        let verbatim = fs::canonicalize(&root).expect("a verbatim path");
        for device in ["CON", "nul", "COM1.txt"] {
            fs::write(verbatim.join(device), b"data").expect("a name like a device");
        }
        let result = run(&WindowsBackend, &root, false, true);
        assert!(
            matches!(&result, Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::Unlisted })
                if path == &root.join("COM1.txt")),
            "{result:?}"
        );
        assert!(verbatim.join("a.temp").exists(), "nothing removed");
        assert_eq!(fs::read(verbatim.join("CON")).expect("kept"), b"data");
    }

    /// Pinned folders: while the walk holds a folder, no other program can
    /// rename it, and the system says so with a sharing violation (32), the
    /// answer of a pin; each level is tried at a moment when nothing below
    /// it is open, so that the answer could only be that of a pin (NTFS
    /// refuses the rename of any folder below which a handle is open with
    /// access denied, 5, pinned or not; finding TP7 of the final review: the
    /// test accepted either at every level, and proved the pin of the
    /// deepest folder alone). The parent of the target is tried when only it
    /// is held (as the check asks about the target), the target when it has
    /// just been opened, `a` and `a/b` as the walk examines their first
    /// entries. The walk's own work is unaffected, and the tree goes whole.
    #[test]
    fn folders_are_pinned_while_they_are_walked() {
        let (guard, root) = tree(&["a/", "a/b/", "a/b/x.temp", "a/b/y.temp", "a/z.temp"]);
        let moments = [
            (Op::Deletable, "t", guard.path().to_path_buf()),
            (Op::List, "", root.clone()),
            (Op::StatAt, "b", root.join("a")),
            (Op::StatAt, "x.temp", root.join("a").join("b")),
        ];
        let tried = std::rc::Rc::new(RefCell::new(Vec::new()));
        let record = std::rc::Rc::clone(&tried);
        let racing = Faulty::new(WindowsBackend).on(move |op, name| {
            for (moment, wanted, level) in &moments {
                let first = !record
                    .borrow()
                    .iter()
                    .any(|(tried, _): &(PathBuf, _)| tried == level);
                if op == *moment && name == *wanted && first {
                    let mut moved = level.as_os_str().to_owned();
                    moved.push("-moved");
                    let outcome = fs::rename(level, PathBuf::from(moved));
                    record.borrow_mut().push((
                        level.clone(),
                        outcome.map_err(|refused| refused.raw_os_error()),
                    ));
                }
            }
            None
        });
        let result = run(&racing, &root, true, true);
        let tried = tried.borrow();
        assert_eq!(tried.len(), 4, "{tried:?}");
        for (level, outcome) in tried.iter() {
            assert_eq!(outcome, &Err(Some(32)), "{}", level.display());
        }
        assert_eq!(counts(result.expect("removed, untouched")), (3, 3));
        assert!(!root.exists());
    }

    /// A folder that another program holds with the right to delete it,
    /// whether or not that program shares its deletion (it shares
    /// everything here), cannot be pinned: the walk's open meets that
    /// program's access, and the folder is refused as held open by another
    /// program, in the words of the check's refusal of an entry so held
    /// (findings RW-7 and PW6 of the final review: the words claimed that the
    /// holder did not share its deletion). The parent of the target is
    /// refused before anything is looked at, in the check and in the
    /// removal alike; a subfolder taken just as the check is about to enter
    /// it (after the check has asked about its deletion) is refused in the
    /// check, and nothing is removed; one taken between the phases, as the
    /// removal is about to enter it, is refused in the removal, after the
    /// junk beside it has gone (finding RW-6: the test claimed the second
    /// phase, and staged neither case there).
    #[test]
    fn folders_held_with_the_right_to_delete_cannot_be_pinned() {
        /// Opens the folder `path` as a program that may delete it would,
        /// sharing everything.
        fn hold(path: &Path) -> fs::File {
            fs::OpenOptions::new()
                .access_mode(0x0001_0000 | 0x0000_0080)
                .share_mode(0x0000_0001 | 0x0000_0002 | 0x0000_0004)
                .custom_flags(0x0200_0000)
                .open(path)
                .expect("hold the folder with the right to delete it")
        }
        let reason = "another program holds it open in a way that the removal cannot share (a console's current folder, for example)";
        let (guard, root) = tree(&["a.temp"]);
        let holder = hold(guard.path());
        for remove in [false, true] {
            let result = run(&WindowsBackend, &root, false, remove);
            assert!(
                matches!(&result, Err(JetsamError::Io { path, source })
                    if path == guard.path()
                        && source.kind() == io::ErrorKind::ResourceBusy
                        && source.to_string() == reason),
                "{remove}: {result:?}"
            );
        }
        drop(holder);
        assert!(root.join("a.temp").exists(), "nothing removed");

        for (nth, removed) in [(1, false), (2, true)] {
            let (_guard, root) = tree(&["a.temp", "sub/", "sub/b.temp"]);
            let sub = root.join("sub");
            let taken = std::rc::Rc::new(RefCell::new(None));
            let keep = std::rc::Rc::clone(&taken);
            let mut seen = 0;
            let held = Faulty::new(WindowsBackend).on(move |op, name| {
                if op == Op::OpenDirAt && name == "sub" {
                    seen += 1;
                    if seen == nth {
                        *keep.borrow_mut() = Some(hold(&sub));
                    }
                }
                None
            });
            let result = run(&held, &root, true, true);
            let refusal = match &result {
                Err(JetsamError::Incomplete {
                    removed: outcome,
                    source,
                }) if removed => {
                    assert_eq!(counts(*outcome), (0, 1), "the junk beside it went");
                    &**source
                }
                Err(error) if !removed => error,
                other => panic!("#{nth}: {other:?}"),
            };
            assert!(
                matches!(refusal, JetsamError::Io { path, source }
                    if path == &root.join("sub")
                        && source.kind() == io::ErrorKind::ResourceBusy
                        && source.to_string() == reason),
                "#{nth}: {result:?}"
            );
            assert!(taken.borrow().is_some(), "#{nth}: taken");
            drop(taken);
            assert_eq!(root.join("a.temp").exists(), !removed, "#{nth}");
            assert!(root.join("sub").join("b.temp").exists(), "#{nth}");
        }
    }

    /// A directory held open by another program without sharing its
    /// deletion cannot be removed (a sharing violation, after the brief
    /// retry), and the check predicts it. This backend's own folder handles
    /// share no deletion either (they pin the folder): while one is open,
    /// the folder can be neither moved nor removed, not even by this
    /// backend, which gives its handle up before each removal; once it is
    /// given up, the folder goes. Junctions are never entered.
    #[test]
    fn directory_handles_and_their_sharing() {
        let (guard, root) = tree(&["sub/"]);
        let outside = guard.path().join("outside");
        fs::create_dir(&outside).expect("create the outside folder");
        junction(&root.join("link"), &outside);
        let backend = WindowsBackend;
        let dir = backend.open_dir(&root).expect("open the tree");
        assert!(backend.open_dir_at(&dir, OsStr::new("link")).is_err());
        let held = fs::OpenOptions::new()
            .access_mode(0x0000_0001)
            .share_mode(0x0000_0001 | 0x0000_0002)
            .custom_flags(0x0200_0000)
            .open(root.join("sub"))
            .expect("open sub without sharing its deletion");
        let refused = backend
            .rmdir_at(&dir, OsStr::new("sub"), Identity::UNKNOWN)
            .expect_err("held without shared deletion");
        assert_eq!(refused.raw_os_error(), Some(32), "{refused}");
        let predicted = backend
            .check_deletable(&dir, OsStr::new("sub"))
            .expect_err("predicted");
        assert_eq!(predicted.kind(), io::ErrorKind::ResourceBusy);
        assert!(root.join("sub").is_dir());
        drop(held);
        let ours = backend
            .open_dir_at(&dir, OsStr::new("sub"))
            .expect("open sub as this backend does");
        let moved = fs::rename(root.join("sub"), root.join("away")).expect_err("pinned");
        assert!(matches!(moved.raw_os_error(), Some(32 | 5)), "{moved}");
        let pinned = backend
            .rmdir_at(&dir, OsStr::new("sub"), Identity::UNKNOWN)
            .expect_err("pinned by this backend's own handle");
        assert_eq!(pinned.raw_os_error(), Some(32), "{pinned}");
        drop(ours);
        backend
            .rmdir_at(&dir, OsStr::new("sub"), Identity::UNKNOWN)
            .expect("removed once the handle is given up");
        assert!(!root.join("sub").exists());
    }

    /// Findings RA7 and RS2: a junk file that another program holds open
    /// without sharing its deletion, and a folder that is a console's
    /// current folder, are refused by the check, with their own reason,
    /// before anything is removed. The check's open is tried again for about
    /// 100 milliseconds first (five pauses of 20 milliseconds), in case the
    /// holder steps aside: so a refusal takes that long at least.
    #[test]
    fn entries_held_without_shared_deletion_are_refused_beforehand() {
        let reason = "another program holds it open in a way that the removal cannot share (a console's current folder, for example)";
        let (_guard, root) = tree(&["a.temp", "b.temp"]);
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0001 | 0x0000_0002)
            .open(root.join("b.temp"))
            .expect("hold b.temp");
        for remove in [false, true] {
            let started = Instant::now();
            let result = run(&WindowsBackend, &root, false, remove);
            let waited = started.elapsed();
            assert!(
                matches!(&result, Err(JetsamError::Io { path, source })
                    if path == &root.join("b.temp")
                        && source.kind() == io::ErrorKind::ResourceBusy
                        && source.to_string() == reason),
                "{remove}: {result:?}"
            );
            assert!(
                waited >= Duration::from_millis(100),
                "{remove}: refused after {waited:?}, without the retry"
            );
        }
        drop(held);
        assert!(root.join("a.temp").exists(), "nothing removed");

        let (_guard, root) = tree(&["a.temp", "sub/", "sub/b.temp"]);
        // A command interpreter that reads its commands from a pipe this
        // test keeps open, so that it waits in sub, and starts nothing else.
        let mut console = Command::new("cmd")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .current_dir(root.join("sub"))
            .spawn()
            .expect("start a console in sub");
        // The console holds its current folder once it has started.
        std::thread::sleep(Duration::from_millis(500));
        let result = run(&WindowsBackend, &root, true, true);
        let _ = console.kill();
        let _ = console.wait();
        assert!(
            matches!(&result, Err(JetsamError::Io { path, source })
                if path == &root.join("sub") && source.to_string() == reason),
            "{result:?}"
        );
        assert!(root.join("a.temp").exists() && root.join("sub/b.temp").exists());
    }

    /// Finding RA6 (the owner's decision): a folder that carries a named
    /// data stream is refused, inside the tree, as a junk folder, or as the
    /// target itself, before anything is removed; the stream of a junk file
    /// goes with the file. The backend's own deletion refuses such a folder
    /// too.
    #[test]
    fn folders_carrying_named_streams_are_refused() {
        let reason = |result: &crate::error::Result<RemoveOutcome>, expected: &Path| {
            matches!(result, Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::NamedStreams })
                if path == expected)
        };
        for (spec, streamed, recursive) in [
            (&["a.temp", "sub/", "sub/b.temp"][..], "sub", true),
            (&["a.temp", "@eaDir/", "@eaDir/b.jpg"][..], "@eaDir", false),
            (&["a.temp"][..], "", false),
        ] {
            let (_guard, root) = tree(spec);
            let folder = if streamed.is_empty() {
                root.clone()
            } else {
                root.join(streamed)
            };
            let mut stream = folder.clone().into_os_string();
            stream.push(":notes.txt");
            fs::write(&stream, b"NOTES IN A STREAM OF THE FOLDER").expect("a named stream");
            let result = run(&WindowsBackend, &root, recursive, true);
            assert!(reason(&result, &folder), "{streamed:?}: {result:?}");
            assert!(
                root.join("a.temp").exists(),
                "{streamed:?}: nothing removed"
            );
            assert_eq!(
                fs::read(&stream).expect("the stream stays"),
                b"NOTES IN A STREAM OF THE FOLDER"
            );
        }
        let (_guard, root) = tree(&["x.temp"]);
        let mut stream = root.join("x.temp").into_os_string();
        stream.push(":Zone.Identifier");
        fs::write(&stream, b"[ZoneTransfer]").expect("a stream of a junk file");
        assert_eq!(
            counts(run(&WindowsBackend, &root, false, true).expect("removed")),
            (1, 1)
        );
        let (_guard, root) = tree(&["sub/"]);
        let mut stream = root.join("sub").into_os_string();
        stream.push(":s");
        fs::write(&stream, b"s").expect("a named stream");
        let dir = WindowsBackend.open_dir(&root).expect("open the tree");
        let refused = WindowsBackend
            .rmdir_at(&dir, OsStr::new("sub"), Identity::UNKNOWN)
            .expect_err("refused");
        assert!(
            refused.to_string().contains("named data streams"),
            "{refused}"
        );
        assert!(root.join("sub").is_dir());
    }

    /// Findings RA1 and RS1: a folder whose name ends in a dot, beside one
    /// named without it, is listed and judged as itself, in the tree and as
    /// the target (reached exactly through a verbatim path); the target
    /// typed without a verbatim prefix is read as every Win32 program reads
    /// it, the dot stripped (finding PC6).
    #[test]
    fn folders_ending_in_a_dot_are_themselves() {
        // In the tree: "x." holds a file that is not junk, "x" only junk.
        let (_guard, root) = tree(&["x/", "x/a.temp"]);
        let verbatim = fs::canonicalize(&root).expect("a verbatim path");
        fs::create_dir(verbatim.join("x.")).expect("create x.");
        fs::write(verbatim.join("x.").join("thesis.docx"), b"my thesis").expect("a thesis");
        let dir = WindowsBackend.open_dir(&root).expect("open the tree");
        let dotted = WindowsBackend
            .open_dir_at(&dir, OsStr::new("x."))
            .expect("open x.");
        assert_eq!(
            WindowsBackend.list(&dotted).expect("listed"),
            vec![OsString::from("thesis.docx")]
        );
        drop((dotted, dir));
        for remove in [false, true] {
            let result = run(&WindowsBackend, &root, true, remove);
            assert!(
                matches!(&result, Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::Unlisted })
                    if path == &root.join("x.").join("thesis.docx")),
                "{remove}: {result:?}"
            );
        }
        assert!(verbatim.join("x").join("a.temp").exists());
        assert!(verbatim.join("x.").join("thesis.docx").exists());

        // As the target, beside a sibling that holds only a describer: the
        // target's own file is refused, and both describers stay.
        let guard = tempfile::tempdir().expect("a temporary directory");
        let base = fs::canonicalize(guard.path()).expect("a verbatim path");
        let target = base.join("Acme Inc.");
        let sibling = base.join("Acme Inc");
        for (folder, files) in [
            (
                &target,
                &[("thesis.docx", "my thesis"), (".DS_Store", "inside")][..],
            ),
            (&sibling, &[(".DS_Store", "outside")][..]),
        ] {
            fs::create_dir(folder).expect("create a folder");
            for (name, content) in files {
                fs::write(folder.join(name), content).expect("a file");
            }
        }
        for remove in [false, true] {
            let result = run(&WindowsBackend, &target, false, remove);
            assert!(
                matches!(&result, Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::Unlisted })
                    if path == &target.join("thesis.docx")),
                "{remove}: {result:?}"
            );
        }
        assert_eq!(
            fs::read(target.join(".DS_Store")).expect("stays"),
            b"inside"
        );
        assert_eq!(
            fs::read(sibling.join(".DS_Store")).expect("stays"),
            b"outside"
        );

        // The describer gate lists the folder itself: a photo that arrives
        // keeps the describer beside it.
        fs::remove_file(target.join("thesis.docx")).expect("remove the thesis");
        fs::write(target.join("a.temp"), b"").expect("a junk file");
        let photo = target.join("photo.jpg");
        let racing = Faulty::new(WindowsBackend).on(move |op, name| {
            if op == Op::Unlink && name == "a.temp" {
                fs::write(&photo, b"a photo").expect("the photo arrives");
            }
            None
        });
        let result = run(&racing, &target, false, true);
        assert!(
            matches!(&result, Err(JetsamError::Incomplete { source, .. })
                if matches!(&**source, JetsamError::ContainsNonJunk { reason: NonJunkReason::Unlisted, .. })),
            "{result:?}"
        );
        assert_eq!(
            fs::read(target.join(".DS_Store")).expect("stays"),
            b"inside"
        );

        // Only junk in the target: removed, and the sibling is untouched.
        fs::remove_file(target.join("photo.jpg")).expect("remove the photo");
        assert_eq!(
            counts(run(&WindowsBackend, &target, false, true).expect("removed")),
            (1, 1)
        );
        assert!(!target.exists());
        assert_eq!(
            fs::read(sibling.join(".DS_Store")).expect("stays"),
            b"outside"
        );

        // Typed without the verbatim prefix, "Acme Inc." is "Acme Inc", as
        // Win32 reads it, and a folder with no such sibling is not found;
        // through the verbatim prefix, it is found as it is.
        let typed = guard.path().join("Acme Inc.");
        assert_eq!(
            counts(run(&WindowsBackend, &typed, false, true).expect("removed")),
            (1, 1)
        );
        assert!(!sibling.exists());
        let lonely = base.join("Lonely.");
        fs::create_dir(&lonely).expect("create Lonely.");
        assert!(matches!(
            run(&WindowsBackend, &guard.path().join("Lonely."), false, true),
            Err(JetsamError::NotFound(_))
        ));
        assert_eq!(
            counts(run(&WindowsBackend, &lonely, false, true).expect("removed")),
            (1, 0)
        );
    }

    /// Held folders are listed through their own handles (finding RA3: a
    /// listing is that of the directory the handle holds, never of a path).
    /// Before folders were pinned, a test of this name renamed the folder
    /// and put a decoy where it was; now neither the folder held nor the
    /// folder above it can be renamed at all, each pinned (a sharing
    /// violation, the answer of a pin, at both levels; finding TP7 of the
    /// final review: a decoy can no longer be staged, so this test says
    /// what it proves), and the listing is the folder's own. The path read
    /// back from the handle is absolute, and names where the folder is.
    #[test]
    fn held_folders_are_listed_through_their_handles() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let parent = guard.path().join("parent");
        fs::create_dir_all(parent.join("dir")).expect("create the folders");
        fs::write(parent.join("dir").join("own.temp"), b"").expect("a file");
        let dir = WindowsBackend.open_dir(&parent).expect("open the parent");
        let child = WindowsBackend
            .open_dir_at(&dir, OsStr::new("dir"))
            .expect("open dir");
        for (from, to) in [("parent/dir", "parent/renamed"), ("parent", "renamed")] {
            let refused =
                fs::rename(guard.path().join(from), guard.path().join(to)).expect_err("pinned");
            assert_eq!(refused.raw_os_error(), Some(32), "{from}: {refused}");
        }
        assert_eq!(
            WindowsBackend.list(&child).expect("listed"),
            vec![OsString::from("own.temp")]
        );
        let opened = WindowsBackend.dir_path(&child).expect("a path");
        assert!(opened.is_absolute(), "{}", opened.display());
        assert!(
            opened.ends_with(Path::new("parent").join("dir")),
            "{}",
            opened.display()
        );
    }

    /// Finding RA4: the object deleted is the object examined, in its
    /// place. An entry renamed out of the tree after the walk examined it,
    /// with another put under its name, is not deleted where it went, and
    /// the newcomer, which was never examined, stays too.
    #[test]
    fn entries_replaced_after_their_examination_stay() {
        let (guard, root) = tree(&["a.temp", "download.crdownload"]);
        let outside = guard.path().join("outside");
        fs::create_dir(&outside).expect("create the outside folder");
        let (entry, finished) = (
            root.join("download.crdownload"),
            outside.join("download.zip"),
        );
        let (from, to) = (entry.clone(), finished.clone());
        let racing = Faulty::new(WindowsBackend).on(move |op, name| {
            if op == Op::Unlink && name == "download.crdownload" && !to.exists() {
                fs::rename(&from, &to).expect("the download finishes elsewhere");
                fs::write(&from, b"a newcomer").expect("a newcomer under its name");
            }
            None
        });
        let result = run(&racing, &root, false, true);
        assert!(stopped_as_moved(&result), "{result:?}");
        assert!(finished.exists(), "the finished download stays");
        assert_eq!(fs::read(&entry).expect("the newcomer stays"), b"a newcomer");
    }

    /// An entry that someone else is deleting (marked for deletion, a handle
    /// to it still open) has gone, for every operation of the removal:
    /// never an error, never counted as removed by this removal (finding
    /// PC1); but the check refuses it, saying so, since its folder cannot
    /// go while it stays (finding TP2 of the final review); once the last
    /// handle closes, it is gone indeed.
    #[test]
    fn entries_being_deleted_have_gone() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let file = guard.path().join("p.temp");
        fs::write(&file, b"").expect("create a file");
        let kept = fs::File::open(&file).expect("keep a handle");
        let marking = fs::OpenOptions::new()
            .access_mode(0x0001_0080)
            .share_mode(0x0000_0007)
            .custom_flags(0x0400_0000)
            .open(&file)
            .expect("open for deletion");
        drop(marking);
        let dir = WindowsBackend.open_dir(guard.path()).expect("open");
        let name = OsStr::new("p.temp");
        let stat = WindowsBackend.stat_at(&dir, name).expect_err("pending");
        assert_eq!(stat.kind(), io::ErrorKind::NotFound, "{stat}");
        assert_eq!(stat.to_string(), BEING_DELETED);
        let unlink = WindowsBackend
            .unlink_at(&dir, name, Identity::UNKNOWN)
            .expect_err("pending");
        assert_eq!(unlink.kind(), io::ErrorKind::NotFound, "{unlink}");
        let checked = WindowsBackend
            .check_deletable(&dir, name)
            .expect_err("refused by the check");
        assert_eq!(
            refusal_of(&checked).map(|found| found.reason),
            Some(BEING_DELETED)
        );
        drop(kept);
        let gone = WindowsBackend.stat_at(&dir, name).expect_err("deleted");
        assert_eq!(gone.kind(), io::ErrorKind::NotFound, "{gone}");
        assert_eq!(refusal_of(&gone), None, "gone, not being deleted");
    }

    /// Finding RA5: a parent path longer than 260 characters that leads
    /// through a junction into a recycle-bin item, and a parent named by
    /// the 8.3 short name of `.Trashes`, are both seen for what they are:
    /// the path read back from the opened folder decides.
    #[test]
    fn parents_inside_unsafe_folders_are_seen_whatever_the_path() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let item = guard
            .path()
            .join("$RECYCLE.BIN")
            .join("S-1-5-21-1")
            .join("$RXYZ");
        let mut deep = item.clone();
        let mut through = guard.path().join("door");
        for letter in ['a', 'b', 'c', 'd', 'e'] {
            let segment = letter.to_string().repeat(50);
            deep.push(&segment);
            through.push(&segment);
        }
        fs::create_dir_all(deep.join("t")).expect("create a deep tree");
        fs::write(deep.join("t").join("x.temp"), b"restorable").expect("a junk file");
        junction(&guard.path().join("door"), &item);
        let target = through.join("t");
        assert!(target.as_os_str().len() > 260, "{}", target.display());
        let result = run(&WindowsBackend, &target, false, true);
        assert!(
            matches!(&result, Err(JetsamError::ContainsNonJunk { reason: NonJunkReason::InsideUnsafe(rule), .. })
                if rule.key == "$RECYCLE.BIN"),
            "{result:?}"
        );
        assert!(deep.join("t").join("x.temp").exists());

        let trash = guard.path().join(".Trashes");
        fs::create_dir_all(trash.join("501").join("t")).expect("create a Trash item");
        fs::write(trash.join("501").join("t").join("x.temp"), b"restorable").expect("a file");
        let output = Command::new("cmd")
            .arg("/c")
            .raw_arg(format!(
                r#"for %I in ("{}") do @echo %~sI"#,
                trash.display()
            ))
            .output()
            .expect("ask for the short name");
        let short = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
        // Where the volume makes no 8.3 names, the short name is the long
        // one, and nothing about short names would be proven.
        if short.file_name() == trash.file_name() {
            unstaged(
                "short-names",
                &format!("the volume gave .Trashes no 8.3 name ({})", short.display()),
            );
            return;
        }
        let result = run(&WindowsBackend, &short.join("501").join("t"), false, true);
        assert!(
            matches!(&result, Err(JetsamError::ContainsNonJunk { reason: NonJunkReason::InsideUnsafe(rule), .. })
                if rule.key == ".Trashes"),
            "{result:?}"
        );
        assert!(trash.join("501").join("t").join("x.temp").exists());
    }

    /// [`run`] through the loopback share, which a removal refuses of itself
    /// (a share of this computer: the second review of 0.4.0), with every
    /// other folder of the system as it is: so that the network engine is
    /// staged on this computer.
    fn run_shared<B: Backend>(
        backend: &B,
        path: &Path,
        recursive: bool,
        remove: bool,
    ) -> crate::error::Result<RemoveOutcome> {
        walk::run_through_shares(
            backend,
            path,
            mac(Options::new().recursive(recursive)),
            remove,
        )
    }

    /// A target reached through the loopback share is refused, to be removed
    /// or cleaned by its local path, by the checks of both, if that share
    /// can be reached (the second review of 0.4.0: `\\localhost\ADMIN$\` is
    /// the folder of Windows); its local path is not.
    #[test]
    fn targets_through_the_loopback_share_are_refused() {
        let (_guard, root) = tree(&["a.temp"]);
        let Some(shared) = through_loopback(&root) else {
            return;
        };
        let options = mac(Options::new().recursive(true));
        let removal = walk::run(&WindowsBackend, &shared, options, false);
        let cleaning = crate::remove_empty::clean(&shared, options, false);
        for refused in [removal.map(|_| ()), cleaning.map(|_| ())] {
            assert!(
                matches!(&refused, Err(JetsamError::Io { path, source })
                    if path == &shared && source.to_string().starts_with(
                        "it is reached through a share of this computer")),
                "{refused:?}"
            );
        }
        assert!(walk::run(&WindowsBackend, &root, options, false).is_ok());
        assert!(root.join("a.temp").exists());
    }

    /// The path of `local` through the administrative share of its drive on
    /// this computer (`\\localhost\C$\...`), if that share can be reached;
    /// where it cannot (no server service), fails the test, unless
    /// `JETSAM_ALLOW_SKIP` names `smb`, when it gives nothing (see
    /// [`unstaged`]).
    fn through_loopback(local: &Path) -> Option<PathBuf> {
        let text = local.to_str().expect("a temporary path in UTF-8");
        let (drive, rest) = text.split_at(2);
        let shared = PathBuf::from(format!(r"\\localhost\{}${rest}", &drive[..1]));
        if fs::metadata(&shared).is_ok() {
            Some(shared)
        } else {
            unstaged("smb", &format!("{} cannot be reached", shared.display()));
            None
        }
    }

    /// Finding C2 through a network share: there the server resolves every
    /// name afresh, through any junction put on the way, so the attack that
    /// a local volume defeats by its handles would succeed; the identifiers
    /// of the listings defeat it. At every moment of the attack, the files
    /// outside the tree survive, and the removal fails. A tree that does not
    /// change is removed through the share all the same.
    #[test]
    fn junctions_swapped_in_never_redirect_the_removal_over_smb() {
        let (guard, root) = tree(&["a.temp", "sub/", "sub/b.temp"]);
        let Some(shared) = through_loopback(&root) else {
            return;
        };
        assert_eq!(
            counts(run_shared(&WindowsBackend, &shared, true, true).expect("removed over SMB")),
            (2, 2)
        );
        assert!(!root.exists());
        drop(guard);
        for (op, name, nth, held) in MOMENTS {
            let (_guard, root, victim) = attack_tree();
            let shared = through_loopback(&root).expect("reached before");
            let (hook, swap) = swap_at(op, name, nth, &root, &victim);
            let attacked = Faulty::new(WindowsBackend).on(hook);
            let result = run_shared(&attacked, &shared, false, true);
            assert!(
                victim_intact(&victim),
                "{op:?} {name:?} #{nth}: files outside the tree were deleted over SMB ({result:?})"
            );
            // The server holds the folder for the walk with the walk's own
            // sharing, so the pin holds through the share too.
            if held {
                assert!(
                    refused_by_the_pin(swap.get(), &result),
                    "{op:?} {name:?} #{nth}: {:?} {result:?}",
                    swap.get()
                );
                continue;
            }
            assert_eq!(swap.get(), Swap::Staged, "{op:?} {name:?} #{nth}");
            assert!(
                result.is_err(),
                "{op:?} {name:?} #{nth}: the removal went through the junction"
            );
        }
    }

    /// `GENERIC_READ`: the access of a program that reads a file's data.
    const GENERIC_READ: u32 = 0x8000_0000;
    /// `FILE_FLAG_OVERLAPPED`, which an oplock's handle needs.
    const OVERLAPPED_IO: u32 = 0x4000_0000;
    /// `FILE_FLAG_BACKUP_SEMANTICS`, which lets a folder be opened.
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    /// How long a removal that meets an oplock may take, at most, in these
    /// tests: generously more than the tenth of a second it waits and the
    /// retries of its opens, so that a slow computer never fails the test,
    /// and far less than an oplock's holder that never lets go would hold
    /// it.
    const BOUND: Duration = Duration::from_secs(5);

    /// Opens `path` (a file or a folder) as another program that takes an
    /// opportunistic lock would: with `access`, sharing everything, for
    /// overlapped I/O, and requests an oplock of `level` on it, which must
    /// be granted. The oplock lasts until it breaks or the handle closes.
    fn oplocked(path: &Path, access: u32, level: u32) -> (fs::File, oplocks::Oplock) {
        let file = fs::OpenOptions::new()
            .access_mode(access)
            .share_mode(0x0000_0007)
            .custom_flags(OVERLAPPED_IO | BACKUP_SEMANTICS)
            .open(path)
            .expect("open as the holder");
        let oplock = oplocks::request(file.as_handle(), level);
        (file, oplock)
    }

    /// Runs the check (or, with `remove`, the removal) of `root` on a
    /// thread of its own, with the backend that `backend` makes there (a
    /// backend with hooks cannot cross threads), and returns what it
    /// returned with how long it took, if it ended within [`BOUND`]; `None`
    /// if it did not (the thread is left to end once the holder lets go).
    fn bounded<B: Backend>(
        root: &Path,
        recursive: bool,
        remove: bool,
        backend: impl FnOnce() -> B + Send + 'static,
    ) -> Option<(crate::error::Result<RemoveOutcome>, Duration)> {
        let (sender, receiver) = mpsc::channel();
        let root = root.to_path_buf();
        std::thread::spawn(move || {
            let backend = backend();
            let started = Instant::now();
            let result = run(&backend, &root, recursive, remove);
            let _ = sender.send((result, started.elapsed()));
        });
        receiver.recv_timeout(BOUND).ok()
    }

    /// Whether `result` is the refusal, naming `path`, of an entry that
    /// another program holds with an oplock that it does not let go of,
    /// whether in the check (nothing removed) or in the removal (`removed`
    /// already gone).
    fn waited_on(
        result: &crate::error::Result<RemoveOutcome>,
        path: &Path,
        removed: (usize, usize),
    ) -> bool {
        let refusal = match result {
            Err(JetsamError::Incomplete {
                removed: gone,
                source,
            }) if counts(*gone) == removed => &**source,
            Err(error) if removed == (0, 0) => error,
            _ => return false,
        };
        matches!(refusal, JetsamError::Io { path: shown, source }
            if shown == path
                && source.kind() == io::ErrorKind::ResourceBusy
                && source.to_string() == WAITED)
    }

    /// The roots of the system name the drive of Windows; that drive's
    /// root is refused as the target of a cleaning however it is written
    /// (its letter, verbatim, through the administrative share), and nothing
    /// is touched; the root of another drive (a subst drive of a temporary
    /// folder, on the same volume as the system but another directory) is
    /// cleaned, opened directly, and its folders kept.
    #[test]
    fn roots_of_drives_are_cleaned_but_the_systems() {
        use crate::remove_empty::clean::ROOT_CLEANED;
        let roots = crate::remove_empty::windows::system_roots();
        let drive = std::env::var_os("SystemDrive").expect("Windows sets SystemDrive");
        let drive = drive.to_str().expect("a drive letter").to_owned();
        assert!(
            roots
                .iter()
                .any(|root| root.to_str() == Some(&format!("{drive}\\"))),
            "{roots:?}"
        );
        let options = mac(Options::new().recursive(true));
        let mut system = vec![format!("{drive}\\"), format!(r"\\?\{drive}\")];
        if let Some(share) = through_loopback(Path::new(&format!("{drive}\\"))) {
            system.push(share.to_string_lossy().into_owned());
        }
        for written in system {
            let refused = crate::remove_empty::clean(Path::new(&written), options, false)
                .expect_err("the root of the system");
            assert!(
                matches!(&refused, JetsamError::Io { source, .. } if source.to_string() == ROOT_CLEANED),
                "{written}: {refused:?}"
            );
        }
        // Another drive: a subst drive of a temporary folder, at a letter
        // that names nothing.
        let (_guard, root) = tree(&["a.temp", "keep.txt", "sub/", "sub/b.temp"]);
        let letter = ('D'..='Z')
            .rev()
            .find(|letter| !Path::new(&format!("{letter}:\\")).exists())
            .expect("a free drive letter");
        let made = Command::new("subst")
            .arg(format!("{letter}:"))
            .arg(&root)
            .status()
            .expect("run subst");
        assert!(made.success(), "subst {letter}:");
        let target = PathBuf::from(format!("{letter}:\\"));
        let cleaned = crate::remove_empty::clean(&target, options, true);
        let _ = Command::new("subst")
            .arg(format!("{letter}:"))
            .arg("/d")
            .status();
        let cleaned = cleaned.expect("cleaned");
        assert_eq!(
            cleaned.removed,
            [target.join("a.temp"), target.join("sub").join("b.temp")]
        );
        assert!(root.join("keep.txt").exists() && root.join("sub").is_dir());
    }

    /// The owner's decision of 1st December 2026, for the reading of a
    /// `._NAME` (decision 14): another program's oplock on it, which an open
    /// for its data breaks and which that program never lets go of, holds
    /// neither the reading nor the cleaning beyond the limits: the reading
    /// fails (or the deletion that follows it is refused), the companion is
    /// kept, and the cleaning reports it, all within [`BOUND`]. The
    /// cleaning judges once the companion's quiet period has passed
    /// ([`settled`]), so that the reading is reached.
    #[test]
    fn oplocks_never_stall_the_reading_of_a_companion() {
        use oplocks::{HANDLE, READ, WRITE};
        let (_guard, root) = tree(&["photo.jpg"]);
        let companion = root.join("._photo.jpg");
        fs::write(&companion, reading::appledouble_file(None)).expect("write a companion");
        let (holder, _oplock) = oplocked(&companion, GENERIC_READ, READ | WRITE | HANDLE);
        // The reading itself, through the engine.
        let (sender, receiver) = mpsc::channel();
        let folder = root.clone();
        std::thread::spawn(move || {
            let dir = WindowsBackend.open_dir(&folder).expect("open the folder");
            let read = WindowsBackend.read_at(&dir, OsStr::new("._photo.jpg"), 0, 26);
            let _ = sender.send(read.map(|excerpt| excerpt.bytes.len()));
        });
        let read = receiver.recv_timeout(BOUND).expect("the reading stalled");
        assert!(
            matches!(&read, Ok(26)) || matches!(&read, Err(error) if error.to_string() == WAITED),
            "{read:?}"
        );
        // The cleaning, off macOS, where the companion is read.
        let (sender, receiver) = mpsc::channel();
        let folder = root.clone();
        std::thread::spawn(move || {
            let cleaned = crate::remove_empty::clean::run(
                &WindowsBackend,
                &folder,
                settled(Options::new()),
                true,
                &mut |_| {},
                walk::NEVER,
            );
            let _ = sender.send(cleaned);
        });
        let cleaned = receiver.recv_timeout(BOUND).expect("the cleaning stalled");
        match cleaned {
            Err(JetsamError::IncompleteClean { cleaned, failures }) => {
                assert!(cleaned.removed.is_empty(), "{cleaned:?}");
                assert!(
                    matches!(&failures[..], [JetsamError::Io { path, source }]
                        if path == &companion && source.to_string() == WAITED),
                    "{failures:?}"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(companion.exists());
        drop(holder);
    }

    /// Findings RW-1 and PW1 of the final review: an opportunistic lock that
    /// its holder never lets go of (a reader's read-handle lock, a writer's
    /// write-caching one) on a junk file never stalls a removal. The
    /// deletion must break it, and wait for the break to be acknowledged,
    /// which a local break never times out; the wait is cancelled after
    /// about a tenth of a second, and the file is refused as held by another
    /// program that did not let go. The check cannot foresee it: it makes no
    /// disposition, and the opens it makes meet no lock (the owner's
    /// decision of 1st December 2026), so the dry run would remove the tree,
    /// and changes nothing; the removal stops at the file, after the junk
    /// before it, whether the lock was there at the check or taken between
    /// the phases. The holder needs nothing but the right to read the file's
    /// attributes. Every outcome comes within [`BOUND`].
    #[test]
    fn oplocks_never_stall_a_removal() {
        use oplocks::{HANDLE, READ, WRITE};
        for (level, access) in [
            (READ | HANDLE, GENERIC_READ),
            (READ | WRITE | HANDLE, GENERIC_READ),
            (READ | HANDLE, 0x0000_0080),
        ] {
            let (_guard, root) = tree(&["a.temp", "x.temp"]);
            let (holder, _oplock) = oplocked(&root.join("x.temp"), access, level);
            let (result, took) = bounded(&root, false, false, || WindowsBackend)
                .unwrap_or_else(|| panic!("{level} {access:#x}: the dry run stalled"));
            assert_eq!(
                result.map(counts).ok(),
                Some((1, 2)),
                "{level} {access:#x}: the dry run, after {took:?}"
            );
            assert!(root.join("a.temp").exists() && root.join("x.temp").exists());
            let (result, took) = bounded(&root, false, true, || WindowsBackend)
                .unwrap_or_else(|| panic!("{level} {access:#x}: the removal stalled"));
            assert!(
                waited_on(&result, &root.join("x.temp"), (0, 1)),
                "{level} {access:#x}: {result:?} after {took:?}"
            );
            drop(holder);
            assert!(
                !root.join("a.temp").exists(),
                "{level}: the junk before it went"
            );
            assert!(root.join("x.temp").exists(), "{level}: the file held stays");

            // Taken between the phases, as the first file goes.
            let (_guard, root) = tree(&["a.temp", "x.temp"]);
            let file = root.join("x.temp");
            let (result, took) = bounded(&root, false, true, move || {
                let held = RefCell::new(None);
                Faulty::new(WindowsBackend).on(move |op, name| {
                    if op == Op::Unlink && name == "a.temp" && held.borrow().is_none() {
                        *held.borrow_mut() = Some(oplocked(&file, access, level));
                    }
                    None
                })
            })
            .unwrap_or_else(|| panic!("{level} {access:#x}: stalled in the removal"));
            assert!(
                waited_on(&result, &root.join("x.temp"), (0, 1)),
                "{level} {access:#x}: {result:?} after {took:?}"
            );
            assert!(root.join("x.temp").exists());
        }
    }

    /// A holder that lets go of its oplock as soon as it is told of the
    /// break (as the search indexer, or a client of a network share, does)
    /// never stops a removal: the break is acknowledged before the wait is
    /// cancelled, and the file goes.
    #[test]
    fn oplocks_let_go_of_promptly_never_stop_a_removal() {
        use oplocks::{HANDLE, READ};
        let (_guard, root) = tree(&["a.temp", "x.temp"]);
        let (holder, oplock) = oplocked(&root.join("x.temp"), GENERIC_READ, READ | HANDLE);
        let (sender, receiver) = mpsc::channel();
        let path = root.clone();
        std::thread::spawn(move || {
            let _ = sender.send(run(&WindowsBackend, &path, false, true));
        });
        // The holder steps aside on the break: it closes its handle.
        oplocks::broken(holder.as_handle(), &oplock);
        drop(holder);
        let result = receiver.recv_timeout(BOUND).expect("the removal ends");
        assert_eq!(counts(result.expect("removed")), (1, 2));
        assert!(!root.exists());
    }

    /// Findings PW1 and PW2 of the final review, for folders. A lister of a
    /// junk folder that holds a read-handle oplock on it, never let go of,
    /// stops the removal at that folder, once its contents and the junk
    /// before it have gone (the folder's deletion must break the lock; the
    /// check, which makes no deletion, cannot foresee it, and the dry run
    /// would remove the tree). A holder with the right to delete the parent
    /// of the target, or a folder of the tree taken between the phases, and
    /// a read-handle oplock on it, never stalls the walk's open that holds
    /// the folder (which completes at once on the oplock, and meets the
    /// holder's access): the folder is refused as held open, within
    /// [`BOUND`].
    #[test]
    fn oplocked_folders_never_stall_a_removal() {
        use oplocks::{HANDLE, READ};
        let reason = "another program holds it open in a way that the removal cannot share (a console's current folder, for example)";
        let listing = 0x0000_0001 | 0x0000_0080;
        let (_guard, root) = tree(&["a.temp", "sub/", "sub/b.temp"]);
        let (holder, _oplock) = oplocked(&root.join("sub"), listing, READ | HANDLE);
        let (result, _) = bounded(&root, true, false, || WindowsBackend).expect("not stalled");
        assert_eq!(result.map(counts).ok(), Some((2, 2)), "the dry run");
        let (result, _) = bounded(&root, true, true, || WindowsBackend).expect("not stalled");
        assert!(waited_on(&result, &root.join("sub"), (0, 2)), "{result:?}");
        drop(holder);
        assert!(!root.join("a.temp").exists() && !root.join("sub").join("b.temp").exists());
        assert!(root.join("sub").exists(), "the folder held stays");

        let (guard, root) = tree(&["a.temp"]);
        let (holder, _oplock) = oplocked(guard.path(), listing | 0x0001_0000, READ | HANDLE);
        for remove in [false, true] {
            let (result, _) =
                bounded(&root, false, remove, || WindowsBackend).expect("not stalled");
            assert!(
                matches!(&result, Err(JetsamError::Io { path, source })
                    if path == guard.path() && source.to_string() == reason),
                "{remove}: {result:?}"
            );
        }
        drop(holder);
        assert!(root.join("a.temp").exists());

        let (_guard, root) = tree(&["a.temp", "sub/", "sub/b.temp"]);
        let sub = root.join("sub");
        let (result, _) = bounded(&root, true, true, move || {
            let held = RefCell::new(None);
            Faulty::new(WindowsBackend).on(move |op, name| {
                if op == Op::Unlink && name == "a.temp" && held.borrow().is_none() {
                    *held.borrow_mut() = Some(oplocked(&sub, listing | 0x0001_0000, READ | HANDLE));
                }
                None
            })
        })
        .expect("not stalled");
        assert!(
            matches!(&result, Err(JetsamError::Incomplete { removed, source })
                if counts(*removed) == (0, 1)
                    && matches!(&**source, JetsamError::Io { path, source }
                        if path == &root.join("sub") && source.to_string() == reason)),
            "{result:?}"
        );
        assert!(root.join("sub").join("b.temp").exists());
    }

    /// Not a test of its own: the running program that
    /// `images_loaded_by_programs_stop_the_removal` needs. That test
    /// runs this very test program, with this test alone, so that an image
    /// stays loaded for as long as that test needs it (that test ends it):
    /// either a copy of the program itself, named like junk, which is the
    /// image of the running program; or the program as it is, told by
    /// `JETSAM_IMAGE` to load a copy of a DLL, named like junk, and keep it
    /// loaded, as an installer keeps loaded a DLL it extracted. Ignored, so
    /// that nothing else runs it.
    #[test]
    #[ignore = "run by images_loaded_by_programs_stop_the_removal, as a running program"]
    fn image_holder() {
        if let Some(image) = std::env::var_os("JETSAM_IMAGE") {
            images::load(Path::new(&image));
            println!("loaded");
        }
        // Held until the test that runs this program closes its input, or
        // ends: the program then ends normally, so that what it ran is
        // counted by the pipeline's coverage (a program that is killed
        // writes none).
        let _ = io::Read::read_to_end(&mut io::stdin(), &mut Vec::new());
    }

    /// Finding RW-3 of the final review: a junk file that a running program
    /// has loaded as an image (an installer runs what it extracted into a
    /// folder of temporary files, and loads its DLLs) cannot be deleted
    /// while it is loaded. No open tells, and the check makes no disposition
    /// (the owner's decision of 1st December 2026, after the focused review
    /// showed that the mark for deletion with which the check foresaw it
    /// could delete junk in a dry run), so the check does not foresee it: the
    /// dry run reports the tree as removable, and changes nothing (every
    /// system call it makes is an open, a query or a listing, and the image
    /// stays, unmarked). The removal meets the refusal at the image's
    /// disposition (`STATUS_CANNOT_DELETE`, the file not read-only), reports
    /// it as such (`LOADED`, `ExecutableFileBusy`), and stops part-way,
    /// having removed only the junk before it. The programs here are a copy
    /// of this test program, running, and this test program running with a
    /// copy of a DLL of the system loaded (the Python package's test loads
    /// the same DLL through ctypes). Once the program has ended, the rest of
    /// the tree goes.
    #[test]
    fn images_loaded_by_programs_stop_the_removal() {
        let system32 =
            PathBuf::from(std::env::var_os("SYSTEMROOT").expect("SYSTEMROOT")).join("System32");
        for dll in [false, true] {
            let (_guard, root) = tree(&["a.temp"]);
            let image = root.join("x.temp");
            let this = std::env::current_exe().expect("this program");
            let mut command = if dll {
                fs::copy(system32.join("version.dll"), &image).expect("a copy of a DLL");
                let mut command = Command::new(&this);
                command.env("JETSAM_IMAGE", &image);
                command
            } else {
                fs::copy(&this, &image).expect("a copy of this program");
                Command::new(&image)
            };
            let mut running = command
                .args([
                    "--ignored",
                    "--exact",
                    "--nocapture",
                    "remove_empty::tests::windows::image_holder",
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("run the holder");
            if dll {
                // Wait until the holder says that the DLL is loaded.
                let mut said = String::new();
                let mut lines = io::BufReader::new(running.stdout.take().expect("its output"));
                while !said.contains("loaded") {
                    said.clear();
                    let read = io::BufRead::read_line(&mut lines, &mut said).expect("read");
                    assert!(read > 0, "the holder ended before it loaded the DLL");
                }
            } else {
                // The image of a program is mapped as its process is created,
                // before spawn returns: it can no longer be deleted.
                assert!(fs::remove_file(&image).is_err(), "the image is mapped");
            }
            // The dry run: removable, as far as anything can tell without
            // asking the system to delete; nothing changed.
            let (result, calls) = journal::kept(|| run(&WindowsBackend, &root, false, false));
            assert_eq!(result.map(counts).ok(), Some((1, 2)), "{dll}: the dry run");
            assert!(
                changed_nothing(&calls),
                "{dll}: the dry run asked for {calls:?}"
            );
            assert!(
                root.join("a.temp").exists(),
                "{dll}: the dry run removed nothing"
            );
            // Not marked for deletion: an open for its attributes succeeds.
            fs::metadata(&image).expect("the image, unmarked");
            // The removal: the junk before the image goes, and the image
            // stops it, said to be loaded.
            let result = run(&WindowsBackend, &root, false, true);
            assert!(
                matches!(&result, Err(JetsamError::Incomplete { removed, source })
                    if counts(*removed) == (0, 1)
                        && matches!(&**source, JetsamError::Io { path, source }
                            if path == &image
                                && source.kind() == io::ErrorKind::ExecutableFileBusy
                                && source.to_string() == LOADED)),
                "{dll}: {result:?}"
            );
            assert!(
                !root.join("a.temp").exists(),
                "{dll}: the junk before it went"
            );
            assert!(image.exists(), "{dll}: the image stays");
            // Its input closed, the holder ends, normally (see image_holder).
            drop(running.stdin.take());
            running.wait().expect("the holder ends");
            assert_eq!(
                counts(run(&WindowsBackend, &root, false, true).expect("removed")),
                (1, 1),
                "{dll}"
            );
            assert!(!root.exists(), "{dll}");
        }
    }

    /// Finding TP2 of the final review, on the real system: a junk file that
    /// another program has marked for deletion (the classic disposition, as
    /// on FAT, or a deletion on close), while a handle to it stays open,
    /// stays in its folder, so the folder cannot go: the check refuses it,
    /// and nothing is removed; once the handle closes, the tree goes.
    #[test]
    fn entries_being_deleted_are_refused_beforehand() {
        let (_guard, root) = tree(&["a.temp", "p.temp"]);
        let kept = fs::OpenOptions::new()
            .access_mode(0x0000_0080)
            .share_mode(0x0000_0007)
            .open(root.join("p.temp"))
            .expect("keep a handle");
        drop(
            fs::OpenOptions::new()
                .access_mode(0x0001_0080)
                .share_mode(0x0000_0007)
                .custom_flags(0x0400_0000)
                .open(root.join("p.temp"))
                .expect("delete it on close"),
        );
        for remove in [false, true] {
            let result = run(&WindowsBackend, &root, false, remove);
            assert!(
                matches!(&result, Err(JetsamError::Io { path, source })
                    if path == &root.join("p.temp")
                        && source.kind() == io::ErrorKind::ResourceBusy
                        && source.to_string() == BEING_DELETED),
                "{remove}: {result:?}"
            );
        }
        assert!(root.join("a.temp").exists(), "nothing removed");
        drop(kept);
        assert_eq!(
            counts(run(&WindowsBackend, &root, false, true).expect("removed")),
            (1, 1)
        );
    }

    /// Findings RW-4, WALK-10 and TP10 of the final review: a target given in
    /// the form of the NT object namespace (`\??\C:\...`), which Windows
    /// takes exactly, as it takes the verbatim form, is removed as the
    /// Python package removes it, a trailing dot of its name included,
    /// never read as a path on the current drive.
    #[test]
    fn targets_in_the_nt_form_are_taken_exactly() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let verbatim = fs::canonicalize(guard.path()).expect("a verbatim path");
        for name in ["album", "album."] {
            fs::create_dir(verbatim.join(name)).expect("create a folder");
            fs::write(verbatim.join(name).join("x.temp"), b"").expect("a junk file");
        }
        let text = verbatim.to_str().expect("a temporary path in UTF-8");
        let nt = PathBuf::from(format!(r"\??\{}", &text[4..]));
        assert_eq!(
            counts(run(&WindowsBackend, &nt.join("album."), false, true).expect("removed")),
            (1, 1)
        );
        assert!(verbatim.join("album").exists(), "its sibling stays");
        assert_eq!(
            counts(run(&WindowsBackend, &nt.join("album"), false, false).expect("checked")),
            (1, 1)
        );
        assert_eq!(
            counts(run(&WindowsBackend, &nt.join("album"), false, true).expect("removed")),
            (1, 1)
        );
        assert!(!verbatim.join("album").exists());
    }

    /// Findings WALK-1 and TP1 of the final review: a companion whose
    /// accompanied name holds an unpaired surrogate (which NTFS allows) is
    /// looked for under that very name, not under the empty one: alone, it
    /// is junk, and a tree holding it goes whole, as the check promised and
    /// as the Python package removes it; beside its junk file, both go.
    /// `classify` calls it junk too.
    #[test]
    fn companions_of_names_that_are_not_valid_utf16() {
        let companion = wide_name(&[0x2E, 0x5F, 0xD800], "x.jpg");
        let (_guard, root) = tree(&["a.temp"]);
        fs::write(root.join(&companion), b"metadata").expect("a companion");
        assert!(matches!(
            crate::is_junk::classify(root.join(&companion)),
            Ok(crate::is_junk::NameVerdict::Junk(_))
        ));
        assert_eq!(
            counts(run(&WindowsBackend, &root, false, false).expect("checked")),
            (1, 2)
        );
        assert_eq!(
            counts(run(&WindowsBackend, &root, false, true).expect("removed")),
            (1, 2)
        );
        assert!(!root.exists());

        let companion = wide_name(&[0x2E, 0x5F, 0xD800], "x.temp");
        let accompanied = wide_name(&[0xD800], "x.temp");
        let (_guard, root) = tree(&["a.temp"]);
        fs::write(root.join(&companion), b"metadata").expect("a companion");
        fs::write(root.join(&accompanied), b"junk").expect("its file");
        assert_eq!(
            counts(run(&WindowsBackend, &root, false, true).expect("removed")),
            (1, 3)
        );
    }

    /// Finding RW-2 of the final review, through a network share (the
    /// computer's own, `\\localhost\C$`), where the redirector refuses the
    /// POSIX deletion and a file is deleted only once every handle to it
    /// has closed: a junk file that another program reads, sharing its
    /// deletion, would stay, marked, and its folder could not go; the check
    /// refuses it, and nothing is removed. Once that program closes it, the
    /// tree goes through the share.
    #[test]
    fn files_that_would_linger_over_smb_are_refused() {
        let (_guard, root) = tree(&["a.temp", "sub/", "sub/x.temp"]);
        let Some(shared) = through_loopback(&root) else {
            return;
        };
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0007)
            .open(root.join("sub").join("x.temp"))
            .expect("read the file");
        let (result, calls) = journal::kept(|| run_shared(&WindowsBackend, &shared, true, true));
        assert!(
            matches!(&result, Err(JetsamError::Io { path, source })
                if path == &shared.join("sub").join("x.temp")
                    && source.kind() == io::ErrorKind::ResourceBusy
                    && source.to_string() == LINGERING),
            "{result:?}"
        );
        assert!(root.join("a.temp").exists(), "nothing removed");
        // Refused by the check, over the share too, which made no call that
        // could change anything.
        assert!(changed_nothing(&calls), "{calls:?}");
        drop(reader);
        assert_eq!(
            counts(run_shared(&WindowsBackend, &shared, true, true).expect("removed over SMB")),
            (2, 2)
        );
        assert!(!root.exists());
    }

    /// Whether every system call in `calls` (a journal of the walk's
    /// thread: see `system::journal`) is one that changes nothing: an open,
    /// a query or a listing. A handle is closed by dropping it, which
    /// changes nothing either, and is not noted.
    fn changed_nothing(calls: &[Call]) -> bool {
        calls
            .iter()
            .all(|call| matches!(call, Call::Open | Call::Query | Call::Listing))
    }

    /// Every entry below `root`, by its path, depth first, in order: what a
    /// tree holds, to compare before and after.
    fn entries(root: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut listed: Vec<PathBuf> = fs::read_dir(root)
            .expect("listed")
            .map(|entry| entry.expect("an entry").path())
            .collect();
        listed.sort();
        for path in listed {
            if path.is_dir() {
                found.extend(entries(&path));
            }
            found.push(path);
        }
        found
    }

    /// The owner's decision of 1st December 2026: the check, and so a dry
    /// run (which is the check alone), changes nothing at all. A journal of
    /// every system call that the walk's thread makes, and of every
    /// disposition that it hands to the waiter's thread (`system::journal`),
    /// holds nothing but opens, queries and listings, for a tree of every
    /// kind of entry that the walk treats apart (which the dry run would
    /// remove), for a tree refused by each refusal that the check foresees
    /// on Windows (a read-only file, a file another program holds without
    /// sharing its deletion, one that another program is deleting, a file
    /// that is not junk), and for a file that another program holds with an
    /// opportunistic lock (which the check cannot see); each tree is as it
    /// was, entry for entry. The removal of the first tree, on the other
    /// hand, shows its dispositions in the journal, which proves that the
    /// journal would see one.
    #[test]
    fn dry_runs_change_nothing() {
        let every_kind = [
            "a.temp",
            "._a.temp",
            ".DS_Store",
            "@eaDir/",
            "@eaDir/x",
            "sub/",
            "sub/y.temp",
        ];
        let (_guard, root) = tree(&every_kind);
        let before = entries(&root);
        let (result, calls) = journal::kept(|| run(&WindowsBackend, &root, true, false));
        assert_eq!(result.map(counts).ok(), Some((3, 5)), "the dry run");
        assert!(changed_nothing(&calls), "{calls:?}");
        for kind in [Call::Open, Call::Query, Call::Listing] {
            assert!(calls.contains(&kind), "{kind:?}: {calls:?}");
        }
        assert_eq!(entries(&root), before, "nothing changed");

        // Each refusal the check foresees, and a lock it cannot see.
        let (_guard, root) = tree(&["a.temp", "x.temp"]);
        let file = root.join("x.temp");
        let before = entries(&root);
        set_read_only(&file, true);
        let (read_only, calls) = journal::kept(|| run(&WindowsBackend, &root, false, false));
        set_read_only(&file, false);
        assert!(read_only.is_err(), "{read_only:?}");
        assert!(changed_nothing(&calls), "read-only: {calls:?}");
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0003)
            .open(&file)
            .expect("read the file without sharing its deletion");
        let (held, calls) = journal::kept(|| run(&WindowsBackend, &root, false, false));
        drop(reader);
        assert!(held.is_err(), "{held:?}");
        assert!(changed_nothing(&calls), "held: {calls:?}");
        let kept = fs::OpenOptions::new()
            .access_mode(0x0000_0080)
            .share_mode(0x0000_0007)
            .open(&file)
            .expect("keep a handle");
        drop(
            fs::OpenOptions::new()
                .access_mode(0x0001_0080)
                .share_mode(0x0000_0007)
                .custom_flags(0x0400_0000)
                .open(&file)
                .expect("delete it on close"),
        );
        let (pending, calls) = journal::kept(|| run(&WindowsBackend, &root, false, false));
        assert!(pending.is_err(), "{pending:?}");
        assert!(changed_nothing(&calls), "being deleted: {calls:?}");
        drop(kept);
        assert!(!file.exists(), "the other program's deletion took effect");
        fs::write(&file, b"").expect("put the file back");
        fs::write(root.join("notes.txt"), b"keep").expect("a file that is not junk");
        let (not_junk, calls) = journal::kept(|| run(&WindowsBackend, &root, false, false));
        assert!(
            matches!(not_junk, Err(JetsamError::ContainsNonJunk { .. })),
            "{not_junk:?}"
        );
        assert!(changed_nothing(&calls), "not junk: {calls:?}");
        fs::remove_file(root.join("notes.txt")).expect("take it away again");
        let (holder, _oplock) = oplocked(&file, GENERIC_READ, oplocks::READ | oplocks::HANDLE);
        let (locked, calls) = journal::kept(|| run(&WindowsBackend, &root, false, false));
        drop(holder);
        assert_eq!(
            locked.map(counts).ok(),
            Some((1, 2)),
            "the lock is not seen"
        );
        assert!(changed_nothing(&calls), "locked: {calls:?}");
        assert_eq!(entries(&root), before, "nothing changed");

        // The removal: its dispositions are in the journal.
        let (removed, calls) = journal::kept(|| run(&WindowsBackend, &root, false, true));
        assert_eq!(removed.map(counts).ok(), Some((1, 2)), "removed");
        assert!(calls.contains(&Call::Set), "{calls:?}");
        assert!(!root.exists());
    }

    /// Finding R2 of the focused review of 1st December 2026, on the real
    /// system, through the computer's own share (`\\localhost\C$`): a
    /// disposition over a network share that waits on another program (here
    /// a program on the server that holds a read-handle oplock on the file,
    /// taken between the phases, and lets go of it two seconds after its
    /// break, as a slow server would answer) is waited for within the limits
    /// of a share, five seconds before its first cancellation, and is never
    /// cancelled when it answers within them: the journal of the walk's
    /// thread holds no cancellation, the removal ends only once the holder
    /// has let go, and the tree goes. Under the limits of a local volume the
    /// call was cancelled at a tenth of a second; a server that honoured the
    /// cancellation would then have had the entry refused as held by an
    /// opportunistic lock, and this one, which does not, held the walk's
    /// thread in the cancellation instead (measured by the review: 2.9 to
    /// 20 seconds). The removal runs on a thread of its own, the holder on
    /// this one, which alone may use the oplock it requested.
    #[test]
    fn dispositions_over_smb_wait_for_a_slow_server() {
        let (_guard, root) = tree(&["a.temp", "x.temp"]);
        let Some(shared) = through_loopback(&root) else {
            return;
        };
        let file = root.join("x.temp");
        let (take, taking) = mpsc::channel::<()>();
        let (taken, waiting) = mpsc::channel::<()>();
        let (answer, answered) = mpsc::channel();
        std::thread::spawn(move || {
            let signals = RefCell::new(Some((take, waiting)));
            let faulty = Faulty::new(WindowsBackend).on(move |op, name| {
                let signalled = if op == Op::Unlink && name == "a.temp" {
                    signals.borrow_mut().take()
                } else {
                    None
                };
                if let Some((take, waiting)) = signalled {
                    take.send(()).expect("the holder listens");
                    waiting
                        .recv_timeout(Duration::from_secs(30))
                        .expect("the holder took its lock");
                }
                None
            });
            let outcome = journal::kept(|| run_shared(&faulty, &shared, false, true));
            let _ = answer.send((outcome, Instant::now()));
        });
        taking
            .recv_timeout(Duration::from_secs(30))
            .expect("the removal reached its first deletion");
        let (holder, oplock) = oplocked(&file, GENERIC_READ, oplocks::READ | oplocks::HANDLE);
        taken.send(()).expect("the removal waits for the lock");
        // The disposition of x.temp breaks the lock; its holder lets go two
        // seconds later, as a slow server would answer.
        oplocks::broken(holder.as_handle(), &oplock);
        std::thread::sleep(Duration::from_secs(2));
        let let_go = Instant::now();
        drop(holder);
        let ((result, calls), ended) = answered
            .recv_timeout(Duration::from_secs(60))
            .expect("the removal ends");
        assert_eq!(result.map(counts).ok(), Some((1, 2)), "removed over SMB");
        assert!(ended >= let_go, "the disposition waited for the holder");
        assert!(calls.contains(&Call::Set), "{calls:?}");
        assert!(!calls.contains(&Call::Cancel), "cancelled: {calls:?}");
        assert!(!root.exists());
    }
}

mod cleaning {
    //! Tests of the cleaning (`clean_dir`, `check_clean`) against every
    //! backend, in the style of the removal's: every rule of section 5 of
    //! the design note of 0.4.0, the failures it carries on past, and the
    //! folders it never enters, crosses or removes.

    use super::reading::appledouble_file;
    use super::*;
    use crate::clean::CleanOutcome;
    use crate::remove_empty::clean::run as clean_run;

    /// The cleaning of the tree at `root` through `backend` as `judge`
    /// judges, removing (`remove`) or checking only.
    fn clean<B: Backend>(
        backend: &B,
        root: &Path,
        judge: Judge,
        remove: bool,
    ) -> crate::error::Result<CleanOutcome> {
        clean_run(backend, root, judge, remove, &mut |_| {}, walk::NEVER)
    }

    /// The files of an outcome, relative to `root`, with "/" between the
    /// components, sorted.
    fn files(root: &Path, outcome: &CleanOutcome) -> Vec<String> {
        let mut names: Vec<String> = outcome
            .removed
            .iter()
            .map(|path| {
                path.strip_prefix(root)
                    .expect("inside the tree")
                    .components()
                    .map(|part| part.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/")
            })
            .collect();
        names.sort();
        names
    }

    /// Everything left in the tree at `root`, relative, folders ending in
    /// "/", sorted.
    fn left(root: &Path) -> Vec<String> {
        fn walk(base: &Path, folder: &Path, into: &mut Vec<String>) {
            for entry in fs::read_dir(folder).expect("list") {
                let entry = entry.expect("an entry");
                let path = entry.path();
                let relative = path
                    .strip_prefix(base)
                    .expect("inside")
                    .to_string_lossy()
                    .replace('\\', "/");
                let kind = fs::symlink_metadata(&path).expect("stat").file_type();
                if kind.is_dir() {
                    into.push(format!("{relative}/"));
                    walk(base, &path, into);
                } else {
                    into.push(relative);
                }
            }
        }
        let mut names = Vec::new();
        walk(root, root, &mut names);
        names.sort();
        names
    }

    /// A tree of every kind of entry a cleaning meets, judged as on macOS.
    const SPEC: [&str; 18] = [
        "a.temp",
        "keep.txt",
        "report.bak",
        "sub/",
        "sub/b.temp",
        "sub/notes.md",
        "__pycache__/",
        "__pycache__/x.cpython-312.pyc",
        "__pycache__/deep/",
        "__pycache__/deep/y.pyc",
        "__pycache__/.Trashes/",
        "__pycache__/.Trashes/z.txt",
        ".Trashes/",
        ".Trashes/c.temp",
        ".trash/",
        ".trash/d.temp",
        ".Trash-1001/",
        ".Trash-1001/e.temp",
    ];

    /// Without `recursive` only the target's own junk files go, no folder is
    /// entered (junk folders included) and nothing else is touched; with it,
    /// every file of a junk folder goes at any depth (an unsafe-named folder
    /// inside it included), ordinary folders are cleaned, unsafe folders in
    /// any spelling or by pattern are never entered, and no folder is ever
    /// removed, empty ones included; the check reports exactly what the
    /// cleaning then removes, and removes nothing.
    fn scopes<B: Backend + Copy>(backend: B) {
        let (_guard, root) = tree(&SPEC);
        let before = left(&root);
        let flat = mac(Options::new());
        let checked = clean(&backend, &root, flat, false).expect("checked");
        assert_eq!(files(&root, &checked), ["a.temp"]);
        assert_eq!(left(&root), before, "a check removes nothing");
        let cleaned = clean(&backend, &root, flat, true).expect("cleaned");
        assert_eq!(cleaned.removed, checked.removed);
        assert!(!root.join("a.temp").exists() && root.join("sub/b.temp").exists());
        let recursive = mac(Options::new().recursive(true));
        let checked = clean(&backend, &root, recursive, false).expect("checked");
        let expected = [
            "__pycache__/.Trashes/z.txt",
            "__pycache__/deep/y.pyc",
            "__pycache__/x.cpython-312.pyc",
            "sub/b.temp",
        ];
        assert_eq!(files(&root, &checked), expected);
        let cleaned = clean(&backend, &root, recursive, true).expect("cleaned");
        assert_eq!(files(&root, &cleaned), expected);
        assert_eq!(
            left(&root),
            [
                ".Trash-1001/",
                ".Trash-1001/e.temp",
                ".Trashes/",
                ".Trashes/c.temp",
                ".trash/",
                ".trash/d.temp",
                "__pycache__/",
                "__pycache__/.Trashes/",
                "__pycache__/deep/",
                "keep.txt",
                "report.bak",
                "sub/",
                "sub/notes.md",
            ]
        );
        // Cleaning a clean tree removes nothing and succeeds.
        let again = clean(&backend, &root, recursive, true).expect("cleaned");
        assert_eq!(again, CleanOutcome::default());
        assert!(root.is_dir(), "the target is never removed");
    }
    both_backends!(
        /// What a cleaning enters, removes and keeps.
        cleanings_remove_junk_files_and_no_folder => scopes
    );

    /// The unsafe option: overridable files go with it alone; a name that a
    /// rule that is not overridable also matches never; folders never; a
    /// .tmp by its age, with and without the option (where the backend can
    /// bind its deletion: see [`deletes_bound`]).
    fn options_and_ages<B: Backend + Copy>(backend: B) {
        let spec = [
            "report.bak",
            ".#report.bak",
            ".notes.swp",
            "x.tmp",
            ".Trashes/",
            ".Trashes/y.bak",
        ];
        let allowing = Options::new().allow_unsafe(true).recursive(true);
        for (judge, expected) in [
            (mac(Options::new().recursive(true)), vec![]),
            (mac(allowing), vec!["report.bak"]),
            (later(Options::new().recursive(true), 721), vec!["x.tmp"]),
            (later(allowing, 49), vec!["report.bak", "x.tmp"]),
        ] {
            let (_guard, root) = tree(&spec);
            let cleaned = match clean(&backend, &root, judge, true) {
                Err(JetsamError::IncompleteClean { cleaned, failures })
                    if !deletes_bound(&backend) =>
                {
                    assert!(
                        matches!(&failures[..], [failure] if unidentified(failure)),
                        "{failures:?}"
                    );
                    assert!(root.join("x.tmp").exists());
                    cleaned
                }
                result => result.expect("cleaned"),
            };
            let expected: Vec<&str> = expected
                .into_iter()
                .filter(|name| *name != "x.tmp" || deletes_bound(&backend))
                .collect();
            assert_eq!(files(&root, &cleaned), expected, "{judge:?}");
            assert!(root.join(".#report.bak").exists() && root.join(".notes.swp").exists());
            assert!(root.join(".Trashes/y.bak").exists(), "folders never");
        }
    }
    both_backends!(
        /// The unsafe option and the age of .tmp in a cleaning.
        cleanings_follow_the_options_and_ages => options_and_ages
    );

    /// Companions as in 0.3.1, and describers judged whole: a companion
    /// goes once its file is gone or junk; a describer only once everything
    /// else in its folder is gone or junk and the folder holds no other
    /// subfolder; a describer folder that goes so is emptied and kept, one
    /// that does not is not entered; off macOS a `.DS_Store` is plain junk,
    /// and a ._NAME beside a file that stays goes only if it holds no
    /// resource fork with content.
    fn companions_and_describers<B: Backend + Copy>(backend: B) {
        let options = Options::new().recursive(true);
        // A leaf folder of junk and describers: everything goes, the
        // describer folder is emptied and kept.
        let spec = [
            ".DS_Store",
            "a.temp",
            "._a.temp",
            "._gone",
            "@eaDir/",
            "@eaDir/thumb.jpg",
        ];
        let (_guard, root) = tree(&spec);
        let cleaned = clean(&backend, &root, mac(options), true).expect("cleaned");
        // The .DS_Store stays: its folder holds a subfolder (the describer
        // folder itself), which stays and may be described.
        assert_eq!(
            files(&root, &cleaned),
            ["._a.temp", "._gone", "@eaDir/thumb.jpg", "a.temp"]
        );
        assert_eq!(left(&root), [".DS_Store", "@eaDir/"]);
        // Without any subfolder, the .DS_Store goes with the junk.
        let (_guard, root) = tree(&[".DS_Store", "a.temp", "._a.temp"]);
        let cleaned = clean(&backend, &root, mac(options), true).expect("cleaned");
        assert_eq!(files(&root, &cleaned), [".DS_Store", "._a.temp", "a.temp"]);
        // Beside a file that stays: the companion and the describers stay
        // on macOS, and the describer folder is not entered.
        let spec = [
            ".DS_Store",
            "photo.jpg",
            "._photo.jpg",
            "@eaDir/",
            "@eaDir/thumb.jpg",
        ];
        let (_guard, root) = tree(&spec);
        let cleaned = clean(&backend, &root, mac(options), true).expect("cleaned");
        assert_eq!(cleaned, CleanOutcome::default());
        // Beside a subfolder, which stays and may be described.
        let (_guard, root) = tree(&[".DS_Store", "a.temp", "sub/"]);
        let cleaned = clean(&backend, &root, mac(options), true).expect("cleaned");
        assert_eq!(files(&root, &cleaned), ["a.temp"]);
        assert!(root.join(".DS_Store").exists());
        // Without recursion a describer folder is never entered.
        let (_guard, root) = tree(&["@eaDir/", "@eaDir/thumb.jpg"]);
        let cleaned = clean(&backend, &root, mac(Options::new()), true).expect("cleaned");
        assert_eq!(cleaned, CleanOutcome::default());
        // Off macOS: the .DS_Store goes beside anything; a ._NAME beside a
        // file that stays goes only if it holds no resource fork.
        let (_guard, root) = tree(&[".DS_Store", "photo.jpg", "sub/"]);
        let cleaned = clean(&backend, &root, elsewhere(options), true).expect("cleaned");
        assert_eq!(files(&root, &cleaned), [".DS_Store"]);
        for (content, goes) in [
            (appledouble_file(None), true),
            (
                appledouble_file(Some(&crate::appledouble::BLANK_FORK)),
                true,
            ),
            (appledouble_file(Some(b"a real resource fork")), false),
            (b"not AppleDouble at all".to_vec(), false),
        ] {
            let (_guard, root) = tree(&["photo.jpg"]);
            fs::write(root.join("._photo.jpg"), &content).expect("write a companion");
            // Within its quiet period it stays, whatever it holds.
            let quiet = clean(&backend, &root, elsewhere(options), false).expect("checked");
            assert_eq!(quiet, CleanOutcome::default());
            let checked = clean(&backend, &root, settled(options), false).expect("checked");
            assert_eq!(checked.removed.len(), usize::from(goes), "{content:?}");
            // A backend that cannot bind the deletion keeps it (see
            // deletes_bound).
            let cleaned = match clean(&backend, &root, settled(options), true) {
                Err(failed) if goes && !deletes_bound(&backend) => {
                    assert!(unidentified(&failed), "{failed:?}");
                    assert!(root.join("._photo.jpg").exists());
                    continue;
                }
                result => result.expect("cleaned"),
            };
            assert_eq!(checked.removed, cleaned.removed);
            assert_eq!(
                files(&root, &cleaned).len(),
                usize::from(goes),
                "{content:?}"
            );
            assert_eq!(root.join("._photo.jpg").exists(), !goes);
            // On macOS it is never read: it stays beside its file.
            if !goes {
                continue;
            }
            fs::write(root.join("._photo.jpg"), &content).expect("write it again");
            let cleaned = clean(&backend, &root, mac(options), true).expect("cleaned");
            assert_eq!(cleaned, CleanOutcome::default());
        }
    }
    both_backends!(
        /// Companions and describers in a cleaning, on macOS and elsewhere.
        cleanings_judge_companions_and_describers => companions_and_describers
    );

    /// A cleaning carries on past every failure, removing everything else it
    /// can, and ends with a failure that lists each with its path and
    /// cause: a file that cannot be removed, a folder that cannot be
    /// opened, a status that cannot be read, a folder replaced between its
    /// examination and its opening; the check predicts what it can.
    fn failures<B: Backend + Copy>(backend: B) {
        let spec = [
            "a.temp",
            "b.temp",
            "c.temp",
            "sub/",
            "sub/d.temp",
            "odd/",
            "odd/e.temp",
        ];
        let options = mac(Options::new().recursive(true));
        let (_guard, root) = tree(&spec);
        let faulty = Faulty::new(backend).on(|op, name| match (op, name.to_str()) {
            (Op::Unlink, Some("b.temp"))
            | (Op::OpenDirAt, Some("sub"))
            | (Op::StatAt, Some("c.temp")) => Some(error(io::ErrorKind::PermissionDenied)),
            _ => None,
        });
        match clean(&faulty, &root, options, true) {
            Err(JetsamError::IncompleteClean { cleaned, failures }) => {
                assert_eq!(files(&root, &cleaned), ["a.temp", "odd/e.temp"]);
                let failed: Vec<_> = failures
                    .iter()
                    .map(|failure| match failure {
                        JetsamError::Io { path, source } => (
                            path.strip_prefix(&root).expect("inside").to_owned(),
                            source.kind(),
                        ),
                        other => panic!("unexpected {other:?}"),
                    })
                    .collect();
                assert_eq!(
                    failed,
                    [
                        (PathBuf::from("b.temp"), io::ErrorKind::PermissionDenied),
                        (PathBuf::from("c.temp"), io::ErrorKind::PermissionDenied),
                        (PathBuf::from("sub"), io::ErrorKind::PermissionDenied),
                    ]
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(root.join("b.temp").exists() && root.join("sub/d.temp").exists());
        // The check predicts the flags (staged through the metadata hook).
        let (_guard, root) = tree(&["a.temp", "b.temp"]);
        let flagged = Faulty::new(backend).meta(|op, name, mut meta| {
            if op == Op::StatAt && name == OsStr::new("b.temp") {
                meta.immutable = true;
            }
            meta
        });
        match clean(&flagged, &root, options, false) {
            Err(JetsamError::IncompleteClean { cleaned, failures }) => {
                assert_eq!(files(&root, &cleaned), ["a.temp"]);
                assert_eq!(failures.len(), 1);
                assert_eq!(
                    failures[0].to_string(),
                    format!("I/O error on '{}'", root.join("b.temp").display())
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(root.join("a.temp").exists(), "a check removes nothing");
        // A folder replaced between its examination and its opening.
        let (_guard, root) = tree(&["sub/", "sub/a.temp"]);
        let replaced = Faulty::new(backend).meta(|op, name, mut meta| {
            if op == Op::StatAt && name == OsStr::new("sub") {
                meta.inode = meta.inode.map(|inode| inode + 1);
            }
            meta
        });
        let result = clean(&replaced, &root, options, true);
        if reports_inodes(&backend) {
            assert!(
                matches!(&result, Err(JetsamError::IncompleteClean { failures, .. })
                    if matches!(&failures[0], JetsamError::Io { source, .. }
                        if source.to_string() == "it was replaced while it was being examined")),
                "{result:?}"
            );
            assert!(root.join("sub/a.temp").exists());
        }
        // The listing of a describer's folder fails: the describer stays.
        let (_guard, root) = tree(&[".DS_Store"]);
        let mut listings = 0;
        let unlistable = Faulty::new(backend).on(move |op, _| {
            if op == Op::List {
                listings += 1;
                if listings > 1 {
                    return Some(error(io::ErrorKind::PermissionDenied));
                }
            }
            None
        });
        assert!(matches!(
            clean(&unlistable, &root, options, true),
            Err(JetsamError::IncompleteClean { cleaned, .. }) if cleaned.removed.is_empty()
        ));
        assert!(root.join(".DS_Store").exists());
    }
    both_backends!(
        /// A cleaning carries on past its failures and lists them.
        cleanings_carry_on_past_failures => failures
    );

    /// Mount points are never crossed: a subfolder on another device (or
    /// another mount) is kept, not entered, without a failure; the target
    /// itself may be the root of a mounted volume.
    fn mounts<B: Backend + Copy>(backend: B) {
        let options = mac(Options::new().recursive(true));
        let (_guard, root) = tree(&["usb/", "usb/a.temp", "b.temp"]);
        let cleaned =
            clean(&on_another_device(backend, "usb"), &root, options, true).expect("cleaned");
        assert_eq!(files(&root, &cleaned), ["b.temp"]);
        // The target examined as the root of another device (only its
        // first examination, as the target's own): it is cleaned all the
        // same, where a removal refuses it.
        let (_guard, root) = tree(&["a.temp"]);
        let mut examined = false;
        let mounted = Faulty::new(backend).meta(move |op, name, mut meta| {
            if op == Op::StatAt && name == OsStr::new("t") && !examined {
                examined = true;
                meta.device = meta.device.map(|device| device + 1);
            }
            meta
        });
        if reports_inodes(&backend) {
            let cleaned = clean(&mounted, &root, options, true).expect("cleaned");
            assert_eq!(files(&root, &cleaned), ["a.temp"]);
        }
    }
    both_backends!(
        /// A cleaning never crosses a mount point, and may clean one.
        cleanings_never_cross_mount_points => mounts
    );

    /// The target is refused as a removal refuses it: an unsafe folder by
    /// its name in any ASCII spelling or by a pattern, a folder inside one,
    /// a path that does not exist or is not a directory; the root of a file
    /// system cannot be named.
    fn targets<B: Backend + Copy>(backend: B) {
        let options = mac(Options::new().recursive(true));
        let (_guard, root) = tree(&[".Trashes/", ".Trashes/a.temp", "plain.temp", ".Trash-1001/"]);
        for (target, key) in [(".Trashes", ".Trashes"), (".Trash-1001", ".Trash-*")] {
            assert!(matches!(
                clean(&backend, &root.join(target), options, true),
                Err(JetsamError::ContainsNonJunk { reason: NonJunkReason::Unsafe(rule), .. }) if rule.key == key
            ));
        }
        let inside = root.join(".Trashes");
        fs::create_dir(inside.join("501")).expect("create a folder");
        assert!(matches!(
            clean(&backend, &inside.join("501"), options, true),
            Err(JetsamError::ContainsNonJunk {
                reason: NonJunkReason::InsideUnsafe(_),
                ..
            })
        ));
        assert!(inside.join("a.temp").exists());
        assert!(matches!(
            clean(&backend, &root.join("missing"), options, true),
            Err(JetsamError::NotFound(_))
        ));
        assert!(matches!(
            clean(&backend, &root.join("plain.temp"), options, true),
            Err(JetsamError::NotADirectory { .. })
        ));
        // The root of the system: "/" on Unix; on Windows the root of the
        // system drive, named by the variable SystemDrive. It need not be the
        // drive the tests run from (the pipeline's Windows runner works on
        // D:, whose root may be cleaned), so the current drive's root ("/")
        // would test nothing there.
        #[cfg(windows)]
        let system_root = {
            let mut drive = std::env::var_os("SystemDrive").expect("Windows sets SystemDrive");
            drive.push("\\");
            PathBuf::from(drive)
        };
        #[cfg(not(windows))]
        let system_root = PathBuf::from("/");
        let refused = clean(&backend, &system_root, options, false).expect_err("refused");
        assert!(
            matches!(&refused, JetsamError::Io { source, .. }
                if source.to_string() == "the root of the system cannot be cleaned; clean a folder inside it instead"),
            "{refused:?}"
        );
        // The target itself must open, and be listed.
        let (_guard, root) = tree(&["a.temp"]);
        let unopenable = Faulty::new(backend).on(|op, name| {
            (op == Op::OpenDirAt && name == OsStr::new("t"))
                .then(|| error(io::ErrorKind::PermissionDenied))
        });
        assert!(matches!(
            clean(&unopenable, &root, options, true),
            Err(JetsamError::Io { .. })
        ));
        let gone = Faulty::new(backend).on(|op, name| {
            (op == Op::OpenDirAt && name == OsStr::new("t")).then(|| error(io::ErrorKind::NotFound))
        });
        assert!(matches!(
            clean(&gone, &root, options, true),
            Err(JetsamError::NotFound(_))
        ));
        let unlistable = Faulty::new(backend)
            .on(|op, _| (op == Op::List).then(|| error(io::ErrorKind::PermissionDenied)));
        assert!(matches!(
            clean(&unlistable, &root, options, true),
            Err(JetsamError::Io { .. })
        ));
        assert!(root.join("a.temp").exists(), "nothing removed");
        // A junk folder named as the target is judged entry by entry.
        let (_guard, root) = tree(&["__pycache__/", "__pycache__/x.pyc", "__pycache__/y.temp"]);
        let cleaned = clean(&backend, &root.join("__pycache__"), options, true).expect("cleaned");
        assert_eq!(files(&root, &cleaned), ["__pycache__/y.temp"]);
    }
    both_backends!(
        /// A cleaning refuses its target as a removal does.
        cleanings_refuse_their_targets_as_removals_do => targets
    );

    /// A folder moved out of the tree while the cleaning is inside it is
    /// never cleaned again, and is reported; the cleaning goes on beside
    /// it. Only a backend that does not pin its folders lets a folder move.
    fn moved_folders<B: Backend + Copy>(backend: B) {
        let options = mac(Options::new().recursive(true));
        let (guard, root) = tree(&["a/", "a/x.temp", "a/y.temp", "b/", "b/z.temp"]);
        let away = guard.path().join("away");
        let moved_from = root.join("a");
        let moved_to = away.clone();
        let mut done = false;
        // The folder leaves the tree as its second file is examined.
        let relocating = Faulty::new(backend).on(move |op, name| {
            if op == Op::StatAt && name == OsStr::new("y.temp") && !done {
                done = true;
                fs::rename(&moved_from, &moved_to).expect("move the folder away");
            }
            None
        });
        match clean(&relocating, &root, options, true) {
            Err(JetsamError::IncompleteClean { cleaned, failures }) => {
                assert_eq!(files(&root, &cleaned), ["a/x.temp", "b/z.temp"]);
                assert_eq!(failures.len(), 1);
                assert!(
                    matches!(&failures[0], JetsamError::Io { path, source }
                        if path == &root.join("a") && source.to_string() == MOVED_CLEANING),
                    "{failures:?}"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(away.join("y.temp").exists(), "never cleaned where it went");
    }

    /// Folders that move during a cleaning, on the backends that do not
    /// pin them.
    #[test]
    fn moved_folders_are_never_cleaned_again() {
        moved_folders(PortableBackend);
        #[cfg(unix)]
        moved_folders(FdBackend);
    }

    /// On Windows the backend pins every folder it is cleaning in: a folder
    /// that another program tries to move away meanwhile cannot be moved
    /// (a sharing violation, or access denied), and the cleaning finishes
    /// where it was, removing everything.
    #[cfg(windows)]
    #[test]
    fn folders_being_cleaned_are_pinned_on_windows() {
        let options = mac(Options::new().recursive(true));
        let (guard, root) = tree(&["a/", "a/x.temp", "a/y.temp", "b/", "b/z.temp"]);
        let away = guard.path().join("away");
        let moved_from = root.join("a");
        let refused = std::rc::Rc::new(std::cell::Cell::new(None));
        let told = std::rc::Rc::clone(&refused);
        let mover = Faulty::new(WindowsBackend).on(move |op, name| {
            if op == Op::StatAt && name == OsStr::new("y.temp") && told.get().is_none() {
                let outcome = fs::rename(&moved_from, &away);
                told.set(Some(outcome.map_err(|error| error.raw_os_error())));
            }
            None
        });
        let cleaned = clean(&mover, &root, options, true).expect("cleaned in place");
        assert!(
            matches!(refused.get(), Some(Err(Some(32 | 5)))),
            "{:?}",
            refused.get()
        );
        assert_eq!(files(&root, &cleaned), ["a/x.temp", "a/y.temp", "b/z.temp"]);
        assert!(root.join("a").is_dir() && root.join("b").is_dir());
    }

    /// The io error of a failure, with the path relative to `root`.
    fn failed(root: &Path, failure: &JetsamError) -> (PathBuf, String) {
        match failure {
            JetsamError::Io { path, source } => (
                path.strip_prefix(root).unwrap_or(path).to_owned(),
                source.to_string(),
            ),
            JetsamError::ContainsNonJunk { path, .. } => (
                path.strip_prefix(root).unwrap_or(path).to_owned(),
                failure.to_string(),
            ),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// The parent of the target found replaced by its path, before a
    /// deletion: the cleaning stops there (nothing below it is the
    /// cleaning's any more), with that one failure, having removed nothing.
    /// Staged through what the look reports, as for the removal.
    fn relocated_parents<B: Backend + Copy>(backend: B) {
        let (_guard, root) = tree(&["a.temp", "b.temp", "sub/", "sub/c.temp"]);
        let lying = Faulty::new(Claiming::<_, false>(backend)).meta(|op, _, mut meta| {
            if op == Op::StatPath {
                meta.kind = FileKind::RegularFile;
            }
            meta
        });
        let options = mac(Options::new().recursive(true));
        match clean(&lying, &root, options, true) {
            Err(JetsamError::IncompleteClean { cleaned, failures }) => {
                assert_eq!(cleaned, CleanOutcome::default());
                assert_eq!(failures.len(), 1, "{failures:?}");
                assert!(
                    matches!(&failures[0], JetsamError::Io { path, source }
                        if path == root.parent().expect("a parent") && source.to_string() == MOVED_CLEANING),
                    "{failures:?}"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(root.join("a.temp").exists() && root.join("sub/c.temp").exists());
    }
    both_backends!(
        /// A parent found replaced by its path stops the cleaning.
        parents_found_replaced_stop_the_cleaning => relocated_parents
    );

    /// An entry gone between its listing and its examination is passed
    /// over; where the backend does not pin its folders the walk looks at
    /// the chain first, which is in place, and goes on. A folder whose look
    /// fails is given up, with the failure, and the cleaning goes on beside
    /// it.
    fn gone_entries_and_failed_looks<B: Backend + Copy>(backend: B) {
        let options = mac(Options::new().recursive(true));
        let (_guard, root) = tree(&["a.temp", "b.temp", "c.temp"]);
        let vanishing = root.join("b.temp");
        let mut gone = false;
        let racing = Faulty::new(backend).on(move |op, name| {
            if op == Op::StatAt && name == OsStr::new("b.temp") && !gone {
                gone = true;
                fs::remove_file(&vanishing).expect("another program removes it");
            }
            None
        });
        let cleaned = clean(&racing, &root, options, true).expect("cleaned");
        assert_eq!(files(&root, &cleaned), ["a.temp", "c.temp"]);
        // The look at the chain fails at the subfolder (its second status,
        // the first being its examination): given up, unless the backend
        // pins it and so never looks.
        let (_guard, root) = tree(&["sub/", "sub/a.temp", "z.temp"]);
        let mut looks = 0;
        let unlookable = Faulty::new(backend).on(move |op, name| {
            if op == Op::StatAt && name == OsStr::new("sub") {
                looks += 1;
                if looks == 2 {
                    return Some(error(io::ErrorKind::PermissionDenied));
                }
            }
            None
        });
        let result = clean(&unlookable, &root, options, true);
        if backend.pins_folders() {
            assert_eq!(
                files(&root, &result.expect("cleaned")),
                ["sub/a.temp", "z.temp"]
            );
        } else {
            match result {
                Err(JetsamError::IncompleteClean { cleaned, failures }) => {
                    assert_eq!(files(&root, &cleaned), ["z.temp"]);
                    assert_eq!(
                        failures
                            .iter()
                            .map(|f| failed(&root, f))
                            .collect::<Vec<_>>(),
                        [(
                            PathBuf::from("sub"),
                            error(io::ErrorKind::PermissionDenied).to_string()
                        )]
                    );
                }
                other => panic!("unexpected {other:?}"),
            }
            assert!(root.join("sub/a.temp").exists());
        }
    }
    both_backends!(
        /// Entries gone meanwhile, and looks at the chain that fail.
        cleanings_pass_over_gone_entries_and_give_up_unlookable_folders => gone_entries_and_failed_looks
    );

    /// Links are never followed nor removed, whatever their names; a
    /// folder link is not entered.
    fn links<B: Backend + Copy>(backend: B) {
        if cfg!(not(unix)) {
            return;
        }
        let options = mac(Options::new().recursive(true));
        let (guard, root) = tree(&[
            "a.temp",
            "b.temp -> a.temp",
            "folder -> ../outside",
            "__pycache__ -> ../outside",
        ]);
        fs::create_dir(guard.path().join("outside")).expect("create a folder");
        fs::write(guard.path().join("outside/c.temp"), b"").expect("create a file");
        let cleaned = clean(&backend, &root, options, true).expect("cleaned");
        assert_eq!(files(&root, &cleaned), ["a.temp"]);
        assert!(fs::symlink_metadata(root.join("b.temp")).is_ok());
        assert!(guard.path().join("outside/c.temp").exists());
    }
    both_backends!(
        /// A cleaning never follows nor removes a link.
        cleanings_never_follow_links => links
    );

    /// The check predicts the refusals that a removal's check predicts: a
    /// denial of the system, and a folder that cannot be written.
    fn predictions<B: Backend + Copy>(backend: B) {
        let options = mac(Options::new());
        let (_guard, root) = tree(&["a.temp", "b.temp"]);
        let denying = Faulty::new(backend).on(|op, name| {
            (op == Op::Deletable && name == OsStr::new("b.temp"))
                .then(|| error(io::ErrorKind::PermissionDenied))
        });
        match clean(&denying, &root, options, false) {
            Err(JetsamError::IncompleteClean { cleaned, failures }) => {
                assert_eq!(files(&root, &cleaned), ["a.temp"]);
                assert_eq!(failures.len(), 1);
                assert_eq!(failed(&root, &failures[0]).0, PathBuf::from("b.temp"));
            }
            other => panic!("unexpected {other:?}"),
        }
        let unwritable = Faulty::new(backend)
            .on(|op, _| (op == Op::Writable).then(|| error(io::ErrorKind::ReadOnlyFilesystem)));
        match clean(&unwritable, &root, options, false) {
            Err(JetsamError::IncompleteClean { cleaned, failures }) => {
                assert_eq!(cleaned, CleanOutcome::default());
                assert_eq!(
                    failures
                        .iter()
                        .map(|f| failed(&root, f).0)
                        .collect::<Vec<_>>(),
                    [PathBuf::from("a.temp"), PathBuf::from("b.temp")]
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(root.join("a.temp").exists() && root.join("b.temp").exists());
    }
    both_backends!(
        /// The check of a cleaning predicts denials and read-only folders.
        checks_of_cleanings_predict_refusals => predictions
    );

    /// What a companion accompanies, of every kind: a folder keeps it, a
    /// junk folder too, since every folder stays in a cleaning (a minor
    /// finding of the hostile review of 0.4.0: `.___pycache__` went beside
    /// a `__pycache__` that stayed), and so does a link; a companion of a
    /// companion goes once that one would (the file it accompanies gone,
    /// or, off macOS, holding no resource fork, its quiet period passed); a
    /// companion of a describer goes with it; a failure to look keeps it,
    /// recorded.
    fn accompanied<B: Backend + Copy>(backend: B) {
        let options = Options::new();
        let (_guard, root) = tree(&[
            "__pycache__/",
            ".___pycache__",
            "sub/",
            "._sub",
            "._x",
            "._._x",
        ]);
        let cleaned = clean(&backend, &root, mac(options), true).expect("cleaned");
        assert_eq!(files(&root, &cleaned), ["._._x", "._x"]);
        assert!(root.join(".___pycache__").exists() && root.join("._sub").exists());
        #[cfg(unix)]
        {
            let (_guard, root) = tree(&["link -> nowhere", "._link"]);
            let cleaned = clean(&backend, &root, mac(options), true).expect("cleaned");
            assert_eq!(cleaned, CleanOutcome::default());
        }
        // On Windows a junction (which needs no privilege), met in the
        // tree, is kept and never followed, and keeps its companion.
        #[cfg(windows)]
        {
            let (guard, root) = tree(&["._link"]);
            let elsewhere = guard.path().join("elsewhere");
            fs::create_dir(&elsewhere).expect("create a folder outside the tree");
            fs::write(elsewhere.join("a.temp"), b"").expect("create a file");
            windows::junction(&root.join("link"), &elsewhere);
            for remove in [false, true] {
                let cleaned =
                    clean(&backend, &root, mac(options.recursive(true)), remove).expect("cleaned");
                assert_eq!(cleaned, CleanOutcome::default());
            }
            assert!(root.join("._link").exists() && elsewhere.join("a.temp").exists());
        }
        // The check, which removes nothing, finds the junk file still there
        // when it judges its companion, and lets the companion go with it.
        let (_guard, root) = tree(&["a.temp", "._a.temp"]);
        let checked = clean(&backend, &root, mac(options), false).expect("checked");
        assert_eq!(files(&root, &checked), ["._a.temp", "a.temp"]);
        // Off macOS: the companion of a companion that holds no fork, once
        // the quiet period has passed; within it, both stay.
        let (_guard, root) = tree(&["x", "._._x"]);
        fs::write(root.join("._x"), appledouble_file(None)).expect("write");
        let kept = clean(&backend, &root, elsewhere(options), false).expect("checked");
        assert_eq!(kept, CleanOutcome::default());
        // A backend that cannot bind the deletion of the companion read keeps
        // it (see deletes_bound); its own companion, released by it and
        // judged by its name, goes all the same, as it would were the
        // deletion of the first to fail for any other reason.
        let cleaned = clean(&backend, &root, settled(options), true);
        if deletes_bound(&backend) {
            assert_eq!(files(&root, &cleaned.expect("cleaned")), ["._._x", "._x"]);
        } else {
            assert!(
                matches!(&cleaned, Err(JetsamError::IncompleteClean { cleaned, failures })
                    if files(&root, cleaned) == ["._._x"]
                        && matches!(&failures[..], [failure] if unidentified(failure))),
                "{cleaned:?}"
            );
            assert!(root.join("._x").exists());
        }
        // A describer and its companion: both go, unless anything stays.
        for (spec, goes) in [
            (&[".DS_Store", "._.DS_Store"][..], true),
            (&[".DS_Store", "._.DS_Store", "keep.txt"][..], false),
        ] {
            let (_guard, root) = tree(spec);
            let cleaned = clean(&backend, &root, mac(options), true).expect("cleaned");
            assert_eq!(files(&root, &cleaned).len(), if goes { 2 } else { 0 });
        }
        // The file it accompanies cannot be examined (its second status,
        // the first being its own examination): kept, recorded.
        let (_guard, root) = tree(&["photo.jpg", "._photo.jpg"]);
        let mut looks = 0;
        let failing = Faulty::new(backend).on(move |op, name| {
            if op == Op::StatAt && name == OsStr::new("photo.jpg") {
                looks += 1;
                if looks == 2 {
                    return Some(error(io::ErrorKind::PermissionDenied));
                }
            }
            None
        });
        match clean(&failing, &root, mac(options), true) {
            Err(JetsamError::IncompleteClean { cleaned, failures }) => {
                assert_eq!(cleaned, CleanOutcome::default());
                assert_eq!(
                    failures
                        .iter()
                        .map(|f| failed(&root, f))
                        .collect::<Vec<_>>(),
                    [(
                        PathBuf::from("._photo.jpg"),
                        error(io::ErrorKind::PermissionDenied).to_string()
                    )]
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    both_backends!(
        /// Companions of folders, links, companions and describers.
        cleanings_judge_what_companions_accompany => accompanied
    );

    /// What a companion accompanies is judged by the name its folder stores
    /// (finding WALK-6): a look that finds it under the companion's own
    /// spelling while the folder stores it under another (as a volume that
    /// ignores case finds `Thumbs.db` stored as `THUMBS.DB`) keeps the
    /// companion, though the name looked for is a junk file's, which would
    /// let it go. Staged through the listing on every volume, so that this
    /// does not depend on how the volume of the test treats case.
    fn stored_under_another_spelling<B: Backend + Copy>(backend: B) {
        let options = mac(Options::new());
        // Stored under the spelling looked for: the companion goes with it.
        let (_guard, root) = tree(&["Thumbs.db", "._Thumbs.db"]);
        let checked = clean(&backend, &root, options, false).expect("checked");
        assert_eq!(files(&root, &checked), ["._Thumbs.db", "Thumbs.db"]);
        // Stored under another: it stays, and so does everything else.
        let respelled = Faulty::new(backend).listing(|names| {
            names
                .into_iter()
                .map(|name| {
                    if name == "Thumbs.db" {
                        OsString::from("THUMBS.DB")
                    } else {
                        name
                    }
                })
                .collect()
        });
        for remove in [false, true] {
            let cleaned = clean(&respelled, &root, options, remove).expect("cleaned");
            assert_eq!(cleaned, CleanOutcome::default());
        }
        assert_eq!(left(&root), ["._Thumbs.db", "Thumbs.db"]);
    }
    both_backends!(
        /// Companions of files stored under another spelling are kept.
        cleanings_judge_companions_by_stored_names => stored_under_another_spelling
    );

    /// A describer is judged on a fresh look at its folder: an entry gone
    /// meanwhile no longer counts, and one that cannot be examined keeps
    /// it, recorded.
    fn neighbours<B: Backend + Copy>(backend: B) {
        let options = mac(Options::new());
        for (kind, expected) in [
            (io::ErrorKind::NotFound, Some(vec![".DS_Store"])),
            (io::ErrorKind::PermissionDenied, None),
        ] {
            let (_guard, root) = tree(&[".DS_Store", "keep.txt"]);
            let mut looks = 0;
            let failing = Faulty::new(backend).on(move |op, name| {
                if op == Op::StatAt && name == OsStr::new("keep.txt") {
                    looks += 1;
                    if looks == 2 {
                        return Some(error(kind));
                    }
                }
                None
            });
            match (clean(&failing, &root, options, true), expected) {
                (Ok(cleaned), Some(expected)) => assert_eq!(files(&root, &cleaned), expected),
                (Err(JetsamError::IncompleteClean { cleaned, failures }), None) => {
                    assert_eq!(cleaned, CleanOutcome::default());
                    assert_eq!(failed(&root, &failures[0]).0, PathBuf::from(".DS_Store"));
                }
                (other, _) => panic!("unexpected {other:?}"),
            }
        }
    }
    both_backends!(
        /// Describers judged on a fresh listing that changes or fails.
        describers_are_judged_on_a_fresh_look => neighbours
    );

    /// Entering a folder: its status read through its handle fails, or
    /// shows another device (a file system mounted on it meanwhile, never
    /// crossed), or its listing fails; each is recorded but the device,
    /// and the cleaning goes on beside it. The target replaced between its
    /// examination and its opening is refused before anything is done.
    fn entering<B: Backend + Copy>(backend: B) {
        let options = mac(Options::new().recursive(true));
        for failing in [Op::StatDir, Op::List] {
            let (_guard, root) = tree(&["sub/", "sub/a.temp", "z.temp"]);
            let mut armed = false;
            let faulty = Faulty::new(backend).on(move |op, name| {
                if op == Op::OpenDirAt && name == OsStr::new("sub") {
                    armed = true;
                } else if armed && op == failing {
                    armed = false;
                    return Some(error(io::ErrorKind::PermissionDenied));
                }
                None
            });
            match clean(&faulty, &root, options, true) {
                Err(JetsamError::IncompleteClean { cleaned, failures }) => {
                    assert_eq!(files(&root, &cleaned), ["z.temp"]);
                    assert_eq!(
                        failures
                            .iter()
                            .map(|f| failed(&root, f))
                            .collect::<Vec<_>>(),
                        [(
                            PathBuf::from("sub"),
                            error(io::ErrorKind::PermissionDenied).to_string()
                        )]
                    );
                }
                other => panic!("{failing:?}: unexpected {other:?}"),
            }
        }
        // Mounted on between its status and its opening.
        let (_guard, root) = tree(&["sub/", "sub/a.temp", "z.temp"]);
        let armed = std::rc::Rc::new(std::cell::Cell::new(false));
        let arming = std::rc::Rc::clone(&armed);
        let mounted = Faulty::new(backend)
            .on(move |op, name| {
                if op == Op::OpenDirAt && name == OsStr::new("sub") {
                    arming.set(true);
                }
                None
            })
            .meta(move |op, _, mut meta| {
                meta.device = Some(meta.device.unwrap_or(1));
                if op == Op::StatDir && armed.replace(false) {
                    meta.device = Some(u64::MAX);
                }
                meta
            });
        let cleaned = clean(&mounted, &root, options, true).expect("cleaned");
        assert_eq!(files(&root, &cleaned), ["z.temp"]);
        // The target replaced: its status names another directory than the
        // one opened.
        if reports_inodes(&backend) {
            let replaced = Faulty::new(backend).meta(|op, name, mut meta| {
                if op == Op::StatAt && name == OsStr::new("t") {
                    meta.inode = meta.inode.map(|inode| inode + 1);
                }
                meta
            });
            let refused = clean(&replaced, &root, options, true).expect_err("refused");
            assert!(
                matches!(&refused, JetsamError::Io { path, source }
                    if path == &root && source.to_string() == "it was replaced while it was being examined"),
                "{refused:?}"
            );
        }
        assert!(root.join("sub/a.temp").exists());
    }
    both_backends!(
        /// Failures on entering a folder, and a replaced target.
        cleanings_record_folders_they_cannot_enter => entering
    );

    /// The key of a root, and whether a root is a root of the system: pure,
    /// with injected values, the same on every platform.
    #[test]
    fn roots_are_told_from_the_systems() {
        use crate::remove_empty::backend::Identity;
        use crate::remove_empty::clean::{SystemRoot, is_system_root, root_key};
        for (path, key) in [
            ("/", Some("/")),
            ("//", Some("/")),
            (r"C:\", Some("c:")),
            (r"c:\Windows", Some("c:")),
            ("C:", Some("c:")),
            ("C:/x", Some("c:")),
            (r"\\?\C:\", Some("c:")),
            (r"\??\D:\", Some("d:")),
            (r"\\Server\Share\", Some(r"\\server\share")),
            (r"\\?\UNC\Server\Share\x", Some(r"\\server\share")),
            ("//server/share", Some(r"\\server\share")),
            (r"\\?\Volume{0123-ABCD}\", Some("volume{0123-abcd}")),
            (r"\\server", None),
            (r"\\server\", None),
            (r"\\?\", None),
            ("/var/folders", None),
            ("relative", None),
            ("", None),
        ] {
            assert_eq!(
                root_key(path.as_bytes()),
                key.map(|key| key.as_bytes().to_vec()),
                "{path}"
            );
        }
        let known = |device, inode| Identity { device, inode };
        let system = |key: &str, device, inode| SystemRoot {
            key: root_key(key.as_bytes()),
            identity: known(device, inode),
        };
        let drive = [system(r"C:\", Some(1), Some(5))];
        // Its spelling, in any form, whatever the identity says.
        assert!(is_system_root(br"c:\", known(Some(9), Some(9)), &drive));
        assert!(is_system_root(br"\\?\C:\", known(Some(9), Some(9)), &drive));
        // Another drive: another device, whatever its identity on it.
        assert!(!is_system_root(br"E:\", known(Some(2), Some(5)), &drive));
        assert!(!is_system_root(br"E:\", known(Some(2), None), &drive));
        // The same directory under another name: a subst drive, the
        // administrative share.
        assert!(is_system_root(br"X:\", known(Some(1), Some(5)), &drive));
        assert!(is_system_root(
            br"\\localhost\C$\",
            known(Some(1), Some(5)),
            &drive
        ));
        // Another directory of the same volume (a subst drive of a folder).
        assert!(!is_system_root(br"Q:\", known(Some(1), Some(6)), &drive));
        // Failing closed: a device unknown on either side, an identity
        // unknown on the same device, no root of the system known.
        assert!(is_system_root(br"E:\", known(None, Some(5)), &drive));
        assert!(is_system_root(
            br"E:\",
            known(Some(2), Some(5)),
            &[system(r"C:\", None, None)]
        ));
        assert!(is_system_root(br"Q:\", known(Some(1), None), &drive));
        assert!(is_system_root(
            br"Q:\",
            known(Some(1), Some(6)),
            &[system(r"C:\", Some(1), None)]
        ));
        assert!(is_system_root(br"E:\", known(Some(2), Some(5)), &[]));
        // Unix: "/", by its spelling and by its identity.
        let slash = [system("/", Some(7), Some(2))];
        assert!(is_system_root(b"/", known(Some(7), Some(2)), &slash));
        assert!(!is_system_root(
            b"/Volumes/USB",
            known(Some(8), Some(2)),
            &slash
        ));
    }

    /// Off macOS a companion that cannot be read beside a file that stays is
    /// kept, and the failure reported (a reading that another program's
    /// oplock holds beyond the limits fails so); one gone as it is read is
    /// kept too, without a failure.
    fn unreadable_companions<B: Backend + Copy>(backend: B) {
        let options = settled(Options::new());
        for (kind, reported) in [
            (io::ErrorKind::PermissionDenied, true),
            (io::ErrorKind::NotFound, false),
        ] {
            let (_guard, root) = tree(&["photo.jpg"]);
            fs::write(root.join("._photo.jpg"), appledouble_file(None)).expect("write");
            let failing =
                Faulty::new(backend).on(move |op, _| (op == Op::Read).then(|| error(kind)));
            let result = clean(&failing, &root, options, true);
            if reported {
                assert!(
                    matches!(&result, Err(JetsamError::IncompleteClean { cleaned, failures })
                        if cleaned.removed.is_empty()
                            && matches!(&failures[..], [JetsamError::Io { path, .. }] if path == &root.join("._photo.jpg"))),
                    "{result:?}"
                );
            } else {
                assert_eq!(result.expect("cleaned"), CleanOutcome::default());
            }
            assert!(root.join("._photo.jpg").exists());
        }
        // A root that cannot be opened.
        let (_guard, root) = tree(&[]);
        let unopenable = Faulty::new(backend)
            .on(|op, _| (op == Op::OpenDir).then(|| error(io::ErrorKind::PermissionDenied)));
        assert!(matches!(
            crate::remove_empty::clean::run_root(
                &unopenable,
                &root,
                &root,
                options,
                true,
                &not_this_tree(),
                Pending::none()
            ),
            Err(JetsamError::Io { .. })
        ));
    }
    both_backends!(
        /// Companions that cannot be read are kept, and reported.
        unreadable_companions_are_kept_and_reported => unreadable_companions
    );

    /// Roots of the system that are not the root of these tests' tree: the
    /// key of `/`, on a device that nothing is on.
    fn not_this_tree() -> [crate::remove_empty::clean::SystemRoot; 1] {
        [crate::remove_empty::clean::SystemRoot {
            key: Some(b"/".to_vec()),
            identity: Identity {
                device: Some(u64::MAX),
                inode: Some(1),
            },
        }]
    }

    /// A root of a file system, which has no parent, is cleaned opened
    /// directly (staged with a folder taken for a root, and a root of the
    /// system that is not it): as any target, the look before each deletion
    /// being at the root itself; a root of the system, or any root where no
    /// root of the system is known, is refused, and nothing is removed; so
    /// is any root on a backend that reports no device (the path-based one
    /// on Windows), which cannot tell a root from the system's.
    fn roots<B: Backend + Copy>(backend: B) {
        use crate::remove_empty::clean::{ROOT_CLEANED, SystemRoot, run_root};
        let options = mac(Options::new().recursive(true));
        let refused_so = |result: &crate::error::Result<CleanOutcome>, root: &Path| {
            matches!(result, Err(JetsamError::Io { path, source })
                if path == root && source.to_string() == ROOT_CLEANED)
        };
        let identity_of = |root: &Path| {
            let dir = backend.open_dir(root).expect("open the root");
            backend.stat_dir(&dir).expect("its status").identity()
        };
        let (_guard, root) = tree(&["a.temp", "keep.txt", "sub/", "sub/b.temp"]);
        let result = run_root(
            &backend,
            &root,
            &root,
            options,
            true,
            &not_this_tree(),
            Pending::none(),
        );
        if identity_of(&root).device.is_none() {
            assert!(refused_so(&result, &root), "{result:?}");
            assert!(root.join("a.temp").exists());
            return;
        }
        assert_eq!(
            files(&root, &result.expect("cleaned")),
            ["a.temp", "sub/b.temp"]
        );
        assert!(root.join("keep.txt").exists() && root.join("sub").is_dir());
        for own in [true, false] {
            let (_guard, root) = tree(&["a.temp"]);
            // The root itself among the roots of the system, or none known.
            let systems = if own {
                vec![SystemRoot {
                    key: None,
                    identity: identity_of(&root),
                }]
            } else {
                vec![]
            };
            let refused = run_root(
                &backend,
                &root,
                &root,
                options,
                false,
                &systems,
                Pending::none(),
            );
            assert!(refused_so(&refused, &root), "{refused:?}");
            let refused = run_root(
                &backend,
                &root,
                &root,
                options,
                true,
                &systems,
                Pending::none(),
            );
            assert!(refused_so(&refused, &root), "{refused:?}");
            assert!(root.join("a.temp").exists());
        }
        let (_guard, root) = tree(&[]);
        let missing = root.join("missing");
        assert!(matches!(
            run_root(
                &backend,
                &missing,
                &missing,
                options,
                true,
                &not_this_tree(),
                Pending::none()
            ),
            Err(JetsamError::NotFound(_))
        ));
    }

    both_backends!(
        /// Roots of file systems are cleaned, but for the system's.
        roots_of_file_systems_are_cleaned_but_the_systems => roots
    );

    /// Where folders are not pinned, a root being cleaned is looked at by
    /// its own path before each deletion: found replaced, the cleaning
    /// stops, having removed nothing, with that one failure, naming the
    /// root.
    fn replaced_roots<B: Backend + Copy>(backend: B) {
        use crate::remove_empty::clean::run_root;
        let options = mac(Options::new().recursive(true));
        // Where folders are not pinned, the root itself is looked at by its
        // path before each deletion: found replaced, the cleaning stops,
        // having removed nothing, with that one failure, naming the root.
        let (_guard, root) = tree(&["a.temp", "b.temp"]);
        // Every status is given a device (as on_another_device does), so
        // that a backend that reports none (the path-based one on Windows)
        // can tell the injected root of the system from this tree's.
        let lying = Faulty::new(Claiming::<_, false>(backend)).meta(|op, _, mut meta| {
            meta.device = Some(meta.device.unwrap_or(1));
            if op == Op::StatPath {
                meta.kind = FileKind::RegularFile;
            }
            meta
        });
        match run_root(
            &lying,
            &root,
            &root,
            options,
            true,
            &not_this_tree(),
            Pending::none(),
        ) {
            Err(JetsamError::IncompleteClean { cleaned, failures }) => {
                assert_eq!(cleaned, CleanOutcome::default());
                assert!(
                    matches!(&failures[..], [JetsamError::Io { path, source }]
                        if path == &root && source.to_string() == MOVED_CLEANING),
                    "{failures:?}"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(root.join("a.temp").exists() && root.join("b.temp").exists());
    }
    both_backends!(
        /// A root found replaced by its path stops the cleaning.
        roots_found_replaced_stop_the_cleaning => replaced_roots
    );

    /// A folder moved out of a root being cleaned is never cleaned again,
    /// and is reported, the chain below the root being looked at by names
    /// from the root down, on the backends that do not pin their folders.
    fn moved_from_roots<B: Backend + Copy>(backend: B) {
        use crate::remove_empty::clean::run_root;
        let options = mac(Options::new().recursive(true));
        let (guard, root) = tree(&["a/", "a/x.temp", "a/y.temp", "b/", "b/z.temp"]);
        let away = guard.path().join("away");
        let moved_from = root.join("a");
        let moved_to = away.clone();
        let mut done = false;
        // Every status is given a device, as in replaced_roots.
        let relocating = Faulty::new(backend)
            .on(move |op, name| {
                if op == Op::StatAt && name == OsStr::new("y.temp") && !done {
                    done = true;
                    fs::rename(&moved_from, &moved_to).expect("move the folder away");
                }
                None
            })
            .meta(|_, _, mut meta| {
                meta.device = Some(meta.device.unwrap_or(1));
                meta
            });
        match run_root(
            &relocating,
            &root,
            &root,
            options,
            true,
            &not_this_tree(),
            Pending::none(),
        ) {
            Err(JetsamError::IncompleteClean { cleaned, failures }) => {
                assert_eq!(files(&root, &cleaned), ["a/x.temp", "b/z.temp"]);
                assert!(
                    matches!(&failures[..], [JetsamError::Io { path, source }]
                        if path == &root.join("a") && source.to_string() == MOVED_CLEANING),
                    "{failures:?}"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(away.join("y.temp").exists(), "never cleaned where it went");
    }

    /// Folders that move out of a root being cleaned, on the backends that
    /// do not pin them.
    #[test]
    fn folders_moved_out_of_roots_are_never_cleaned_again() {
        moved_from_roots(PortableBackend);
        #[cfg(unix)]
        moved_from_roots(FdBackend);
    }

    /// On the Mac's own volume, which ignores case, a folder named `.trash`
    /// is the unsafe `.Trash`, and a cleaning neither enters it nor accepts
    /// it, nor `.TRASHES`, as its target.
    #[cfg(target_os = "macos")]
    #[test]
    fn unsafe_folders_in_another_spelling_on_the_macs_own_volume() {
        let options = mac(Options::new().recursive(true));
        for backend_is_fd in [false, true] {
            let (_guard, root) = tree(&[".trash/", ".trash/a.temp", "b.temp"]);
            let cleaned = if backend_is_fd {
                clean(&FdBackend, &root, options, true)
            } else {
                clean(&PortableBackend, &root, options, true)
            }
            .expect("cleaned");
            assert_eq!(files(&root, &cleaned), ["b.temp"]);
            assert!(
                root.join(".Trash/a.temp").exists(),
                "the volume ignores case"
            );
            // A companion that spells its file otherwise than the folder
            // stores it: what the volume finds under that spelling is not
            // judged as the file, and the companion is kept, as the
            // classification keeps it.
            fs::write(root.join("photo.jpg"), b"").expect("create a file");
            fs::write(root.join("._Photo.jpg"), b"").expect("create a companion");
            let cleaned = clean(&FdBackend, &root, mac(Options::new()), true).expect("cleaned");
            assert_eq!(cleaned, CleanOutcome::default());
            fs::remove_file(root.join("._Photo.jpg")).expect("remove the companion");
            fs::create_dir(root.join(".TRASHES")).expect("create a folder");
            assert!(matches!(
                clean(&FdBackend, &root.join(".trashes"), options, true),
                Err(JetsamError::ContainsNonJunk { reason: NonJunkReason::Unsafe(rule), .. }) if rule.key == ".Trashes"
            ));
        }
    }
}

mod reading {
    //! Tests of the reading of a companion `._NAME` off macOS (the owner's
    //! decision 14 of 2nd December 2026) through every backend: what
    //! `read_at` returns, and how the removal re-checks a companion.

    use super::*;

    /// An `AppleDouble` file of one entry: Finder information alone, or a
    /// resource fork holding `fork`.
    pub(super) fn appledouble_file(fork: Option<&[u8]>) -> Vec<u8> {
        let (id, content): (u32, &[u8]) = match fork {
            Some(fork) => (2, fork),
            None => (9, &[0; 32]),
        };
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x0005_1607_u32.to_be_bytes());
        bytes.extend_from_slice(&0x0002_0000_u32.to_be_bytes());
        bytes.extend_from_slice(b"Mac OS X        ");
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&id.to_be_bytes());
        bytes.extend_from_slice(&38_u32.to_be_bytes());
        bytes.extend_from_slice(&u32::try_from(content.len()).expect("small").to_be_bytes());
        bytes.extend_from_slice(content);
        bytes
    }

    /// `read_at` reads through the folder's handle: the bytes asked for
    /// from an offset, fewer at the end of the file, none past it, with the
    /// file's size, identity and newest time as its status gives them; a
    /// folder, or a name that is not there, is refused.
    fn reads<B: Backend>(backend: B) {
        let (_guard, root) = tree(&["sub/"]);
        fs::write(root.join("f"), b"0123456789").expect("write a file");
        let dir = backend.open_dir(&root).expect("open the folder");
        let status = backend.stat_at(&dir, OsStr::new("f")).expect("stat");
        let excerpt = backend.read_at(&dir, OsStr::new("f"), 2, 4).expect("read");
        assert_eq!(excerpt.bytes, b"2345");
        assert_eq!(excerpt.size, 10);
        assert!(!excerpt.identity.differs(status.identity()));
        assert_eq!(excerpt.newest, status.newest);
        let tail = backend
            .read_at(&dir, OsStr::new("f"), 8, 100)
            .expect("read");
        assert_eq!(tail.bytes, b"89");
        let past = backend.read_at(&dir, OsStr::new("f"), 50, 4).expect("read");
        assert_eq!(past.bytes, b"");
        assert!(backend.read_at(&dir, OsStr::new("sub"), 0, 4).is_err());
        assert!(backend.read_at(&dir, OsStr::new("missing"), 0, 4).is_err());
    }
    both_backends!(
        /// Every backend reads part of a file through its folder.
        files_are_read_through_their_folders => reads
    );

    /// On Windows a companion is read through the engine while another
    /// program holds it open, sharing reading and writing (as the Finder's
    /// client or Samba may): the reading shares everything, so it neither
    /// fails nor disturbs the holder.
    #[cfg(windows)]
    #[test]
    fn files_held_open_are_read_on_windows() {
        let (_guard, root) = tree(&[]);
        fs::write(root.join("._photo.jpg"), appledouble_file(None)).expect("write a companion");
        let held = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join("._photo.jpg"))
            .expect("hold the companion open");
        let dir = WindowsBackend.open_dir(&root).expect("open the folder");
        let excerpt = WindowsBackend
            .read_at(&dir, OsStr::new("._photo.jpg"), 0, 26)
            .expect("read while held");
        assert_eq!(excerpt.bytes.len(), 26);
        assert_eq!(excerpt.size, 70);
        drop(held);
    }

    /// The removal re-checks a companion just before it is unlinked: off
    /// macOS, a `._NAME` whose file arrived meanwhile goes if it holds no
    /// resource fork with content, and stops the removal if it holds one
    /// (or cannot be read with certainty, or has changed since its status
    /// was read); on macOS it stops the removal whatever it holds. A
    /// backend that cannot bind the deletion keeps one that would go (see
    /// [`deletes_bound`]).
    fn rechecks<B: Backend + Copy>(backend: B) {
        for (content, host, goes) in [
            (appledouble_file(None), None, true),
            (
                appledouble_file(Some(&crate::appledouble::BLANK_FORK)),
                None,
                true,
            ),
            (appledouble_file(Some(b"a real fork")), None, false),
            (b"garbage".to_vec(), None, false),
            (appledouble_file(None), Some(Platform::MacOs), false),
        ] {
            let (_guard, root) = tree(&[]);
            fs::write(root.join("._photo.jpg"), &content).expect("write a companion");
            let arrival = root.join("photo.jpg");
            let mut arrived = false;
            let faulty = Faulty::new(backend).on(move |op, name| {
                if op == Op::StatAt && name == OsStr::new("photo.jpg") && !arrived {
                    arrived = true;
                    fs::write(&arrival, b"").expect("the file arrives");
                }
                None
            });
            // Judged once the quiet period of the companion has passed.
            let judge = Judge {
                host,
                ..settled(Options::new())
            };
            let result = walk::run(&faulty, &root, judge, true);
            if goes && !deletes_bound(&backend) {
                assert!(result.as_ref().is_err_and(unidentified), "{result:?}");
                assert!(root.join("._photo.jpg").exists());
            } else if goes {
                assert!(
                    matches!(&result, Err(JetsamError::Incomplete { removed, source })
                        if removed.files_removed == 1
                            && matches!(**source, JetsamError::ContainsNonJunk { reason: NonJunkReason::Unlisted, .. })),
                    "{result:?}"
                );
                assert!(!root.join("._photo.jpg").exists());
            } else {
                assert!(
                    matches!(
                        &result,
                        Err(JetsamError::ContainsNonJunk {
                            reason: NonJunkReason::Accompanies(_),
                            ..
                        })
                    ),
                    "{result:?}"
                );
                assert!(root.join("._photo.jpg").exists());
            }
        }
        // Changed between its status and its reading: kept.
        let (_guard, root) = tree(&["photo.jpg"]);
        fs::write(root.join("._photo.jpg"), appledouble_file(None)).expect("write a companion");
        let changed = Faulty::new(backend).meta(|op, name, mut meta| {
            if op == Op::StatAt && name == OsStr::new("._photo.jpg") {
                meta.newest = Some(SystemTime::UNIX_EPOCH);
            }
            meta
        });
        let cleaned = cleaning_of(&changed, &root);
        assert!(cleaned.removed.is_empty(), "{cleaned:?}");
        assert!(root.join("._photo.jpg").exists());
    }
    both_backends!(
        /// The removal and the cleaning read a companion off macOS, and
        /// keep what is not certain.
        companions_are_read_off_macos => rechecks
    );

    /// The cleaning of `root` off macOS, recursive.
    fn cleaning_of<B: Backend>(backend: &B, root: &Path) -> crate::clean::CleanOutcome {
        crate::remove_empty::clean::run(
            backend,
            root,
            elsewhere(Options::new().recursive(true)),
            true,
            &mut |_| {},
            walk::NEVER,
        )
        .expect("cleaned")
    }
}

mod hostile_review {
    //! Tests of the fixes of the hostile review of 0.4.0 in the removal and
    //! the cleaning, against every backend: the companion of a listed file
    //! (L1), the look at each file immediately before its unlink and the
    //! reading after the look at the chain (U1), the names of a folder
    //! listed once for its companions (Q1), the roots of the system by
    //! their identity (S1), the report of each file as it goes, and the
    //! check's words for a folder that this process may not write.

    use super::reading::appledouble_file;
    use super::*;
    use crate::clean::CleanOutcome;
    use crate::remove_empty::backend::CHANGED;
    use crate::remove_empty::clean::{
        Cleaned, Listed, SYSTEM_VOLUME_CLEANED, SystemRoot, below, is_system_volume,
        run_listed as clean_listed,
    };
    use crate::remove_empty::system_folders::Protected;

    /// The cleaning of `root` through `backend` as `judge` judges, with the
    /// list `pending`, removing or checking, every file reported collected.
    fn cleaning<B: Backend>(
        backend: &B,
        root: &Path,
        judge: Judge,
        remove: bool,
        pending: Pending,
    ) -> (crate::error::Result<CleanOutcome>, Vec<PathBuf>) {
        let mut reported = Vec::new();
        let result = clean_listed(
            backend,
            root,
            judge,
            remove,
            pending,
            &mut |path| {
                reported.push(path.to_path_buf());
            },
            walk::NEVER,
        );
        (result, reported)
    }

    /// The companion of a file on the list of reboot operations is kept
    /// on every platform, whatever it holds (finding L1): by the removal,
    /// which looks for the file again just before the companion goes (here
    /// it arrives then, listed by its path), and by the cleaning; not
    /// listed, the same companion goes, released by its file, which is junk
    /// (`a.temp`): by its name alone, so that its deletion is not bound to
    /// its times, and it goes on every backend, one that reads no identity
    /// included (the second hostile review of 0.4.0: the removal bound it,
    /// and such a backend refused it).
    fn companions_of_listed_files<B: Backend + Copy>(backend: B) {
        for listed in [true, false] {
            let (_guard, root) = tree(&["a.temp"]);
            let file = root.join("a.temp");
            let pending = if listed {
                listing_by_path(&file)
            } else {
                Pending::none()
            };
            fs::remove_file(&file).expect("remove the file until it arrives");
            fs::write(root.join("._a.temp"), appledouble_file(None)).expect("write");
            let mut arrived = false;
            let arriving = Faulty::new(backend).on(move |op, name| {
                if op == Op::StatAt && name == OsStr::new("a.temp") && !arrived {
                    arrived = true;
                    fs::write(&file, b"").expect("the file arrives");
                }
                None
            });
            let result = walk::run_listed(&arriving, &root, settled(Options::new()), true, pending);
            if listed {
                assert!(
                    matches!(
                        &result,
                        Err(JetsamError::ContainsNonJunk {
                            reason: NonJunkReason::Accompanies(_),
                            ..
                        })
                    ),
                    "{result:?}"
                );
                assert!(root.join("._a.temp").exists());
            } else {
                assert!(
                    matches!(&result, Ok(removed) if removed.files_removed == 2),
                    "{result:?}"
                );
            }
        }
        // The cleaning.
        let (_guard, root) = tree(&["a.temp"]);
        fs::write(root.join("._a.temp"), appledouble_file(None)).expect("write");
        let pending = listing(&backend, &root.join("a.temp"));
        for remove in [false, true] {
            let (cleaned, _) = cleaning(
                &backend,
                &root,
                settled(Options::new()),
                remove,
                pending.clone(),
            );
            assert_eq!(cleaned.expect("cleaned"), CleanOutcome::default());
        }
        assert!(root.join("a.temp").exists() && root.join("._a.temp").exists());
        // A companion of the companion of a listed file stays too: neither
        // is released by the file, which stays.
        let (_guard, root) = tree(&["x", "._x", "._._x"]);
        let pending = listing(&backend, &root.join("x"));
        let (cleaned, _) = cleaning(&backend, &root, mac(Options::new()), true, pending);
        assert_eq!(cleaned.expect("cleaned"), CleanOutcome::default());
        assert!(root.join("._._x").exists());
    }
    both_backends!(
        /// Companions of listed files are kept by the removal and the
        /// cleaning, whatever they hold.
        companions_of_listed_files_are_kept => companions_of_listed_files
    );

    /// A file whose status, taken again immediately before its unlink, is
    /// not the one judged is kept and reported (finding U1), on every
    /// backend that does not pin its folders (one that does binds its
    /// deletion to the object itself): another identity (`MOVED`), or, for a
    /// file judged by its age, another modification time (`CHANGED`), or no
    /// identity, then or now (`UNIDENTIFIED`: it cannot be shown to be the
    /// file judged); a file gone at that look is not removed, and nothing
    /// is reported. A backend that reads no identity at all (see
    /// [`deletes_bound`]) cannot tell another identity, and says so.
    fn looks_before_unlinks<B: Backend + Copy>(backend: B) {
        let checks = !backend.pins_folders();
        let replaced = if deletes_bound(&backend) {
            MOVED
        } else {
            UNIDENTIFIED
        };
        for (alter, words) in [
            (
                (|meta: &mut Meta| meta.inode = meta.inode.map(|inode| inode + 1)) as fn(&mut Meta),
                replaced,
            ),
            (
                |meta: &mut Meta| meta.modified = Some(SystemTime::now()),
                CHANGED,
            ),
            (|meta: &mut Meta| meta.inode = None, UNIDENTIFIED),
        ] {
            // The removal: the third status of the file (the check's, the
            // removal's, and the look before the unlink) is altered.
            let (_guard, root) = tree(&["x.tmp"]);
            let mut looks = 0;
            let altered = Faulty::new(backend).meta(move |op, name, mut meta| {
                if op == Op::StatAt && name == OsStr::new("x.tmp") {
                    looks += 1;
                    if looks == 3 {
                        alter(&mut meta);
                    }
                }
                meta
            });
            let result = walk::run(&altered, &root, later(Options::new(), 721), true);
            if checks {
                assert!(
                    matches!(&result, Err(JetsamError::Io { path, source }) if path == &root.join("x.tmp") && source.to_string() == words),
                    "{result:?}"
                );
                assert!(root.join("x.tmp").exists());
            } else {
                assert_eq!(result.map(RemoveOutcome::total).ok(), Some(2));
            }
            // The cleaning: the second status (the walk's, and the look).
            let (_guard, root) = tree(&["x.tmp"]);
            let mut looks = 0;
            let altered = Faulty::new(backend).meta(move |op, name, mut meta| {
                if op == Op::StatAt && name == OsStr::new("x.tmp") {
                    looks += 1;
                    if looks == 2 {
                        alter(&mut meta);
                    }
                }
                meta
            });
            let (result, reported) = cleaning(
                &altered,
                &root,
                later(Options::new(), 721),
                true,
                Pending::none(),
            );
            if checks {
                assert!(
                    matches!(&result, Err(JetsamError::IncompleteClean { cleaned, failures })
                        if cleaned.removed.is_empty()
                            && matches!(&failures[..], [JetsamError::Io { source, .. }] if source.to_string() == words)),
                    "{result:?}"
                );
                assert!(reported.is_empty() && root.join("x.tmp").exists());
            } else {
                assert_eq!(result.expect("cleaned").removed, [root.join("x.tmp")]);
            }
        }
        // Gone at the look: not removed, nothing reported.
        let (_guard, root) = tree(&["a.temp"]);
        let mut looks = 0;
        let vanishing = Faulty::new(backend).on(move |op, name| {
            if op == Op::StatAt && name == OsStr::new("a.temp") {
                looks += 1;
                if looks == 2 {
                    return Some(error(io::ErrorKind::NotFound));
                }
            }
            None
        });
        let (result, _) = cleaning(
            &vanishing,
            &root,
            mac(Options::new()),
            true,
            Pending::none(),
        );
        let cleaned = result.expect("cleaned");
        assert_eq!(cleaned.removed.is_empty(), checks);
    }
    both_backends!(
        /// Each file is looked at again immediately before its unlink.
        files_are_looked_at_again_before_their_unlink => looks_before_unlinks
    );

    /// In the removal, a look before an unlink that fails stops the removal,
    /// the file kept, on every backend that looks; one that finds the file
    /// gone does not remove it then, and its folder, found not empty, is
    /// listed again, and the file goes on the next turn.
    fn removals_that_look_again<B: Backend + Copy>(backend: B) {
        let checks = !backend.pins_folders();
        let (_guard, root) = tree(&["a.temp"]);
        let mut looks = 0;
        let failing = Faulty::new(backend).on(move |op, name| {
            if op == Op::StatAt && name == OsStr::new("a.temp") {
                looks += 1;
                if looks == 3 {
                    return Some(error(io::ErrorKind::PermissionDenied));
                }
            }
            None
        });
        let result = walk::run(&failing, &root, mac(Options::new()), true);
        assert_eq!(result.is_err(), checks, "{result:?}");
        // Gone at the removal's look: not removed then; its folder, found
        // not empty, is listed again, and the file goes on the next turn.
        let (_guard, root) = tree(&["a.temp"]);
        let mut looks = 0;
        let vanishing = Faulty::new(backend).on(move |op, name| {
            if op == Op::StatAt && name == OsStr::new("a.temp") {
                looks += 1;
                if looks == 3 {
                    return Some(error(io::ErrorKind::NotFound));
                }
            }
            None
        });
        let removed = walk::run(&vanishing, &root, mac(Options::new()), true).expect("removed");
        assert_eq!(removed.files_removed, 1);
        assert!(!root.exists());
    }
    both_backends!(
        /// The removal's looks before its unlinks, failing or finding
        /// nothing.
        removals_look_again_before_their_unlinks => removals_that_look_again
    );

    /// A companion read off macOS is read only once the chain of folders
    /// has been looked at, and looked at again after its reading, before
    /// its unlink, on every backend that does not pin its folders (one
    /// that cannot bind the deletion keeps it at that look, and unlinks
    /// nothing: see [`deletes_bound`]).
    fn reads_after_the_chain<B: Backend + Copy>(backend: B) {
        let (_guard, root) = tree(&["photo.jpg"]);
        fs::write(root.join("._photo.jpg"), appledouble_file(None)).expect("write");
        let operations = std::rc::Rc::new(RefCell::new(Vec::new()));
        let seen = std::rc::Rc::clone(&operations);
        let recording = Faulty::new(backend).on(move |op, name| {
            seen.borrow_mut().push((op, name.to_owned()));
            None
        });
        let (result, _) = cleaning(
            &recording,
            &root,
            settled(Options::new()),
            true,
            Pending::none(),
        );
        let bound = deletes_bound(&backend);
        if bound {
            assert_eq!(result.expect("cleaned").removed, [root.join("._photo.jpg")]);
        } else {
            assert!(result.as_ref().is_err_and(unidentified), "{result:?}");
        }
        let operations = operations.borrow();
        let at = |wanted: Op| {
            operations
                .iter()
                .rposition(|(op, name)| *op == wanted && name == OsStr::new("._photo.jpg"))
        };
        let read = operations
            .iter()
            .position(|(op, _)| *op == Op::Read)
            .expect("read");
        let unlinked = at(Op::Unlink);
        assert_eq!(unlinked.is_some(), bound, "{operations:?}");
        if !backend.pins_folders() {
            // The look at the parent, by its path, comes just before.
            let looked = operations[..read]
                .iter()
                .rposition(|(op, _)| *op == Op::StatPath)
                .expect("the chain looked at");
            assert!(
                operations[looked..read]
                    .iter()
                    .all(|(op, _)| matches!(op, Op::StatPath | Op::StatAt)),
                "{operations:?}"
            );
            let looked_again = at(Op::StatAt).expect("looked at again");
            assert!(
                read < looked_again && unlinked.is_none_or(|unlinked| looked_again < unlinked),
                "{operations:?}"
            );
        }
        assert!(unlinked.is_none_or(|unlinked| read < unlinked));
    }
    both_backends!(
        /// Companions are read after the chain is looked at.
        companions_are_read_after_the_chain => reads_after_the_chain
    );

    /// The names of a folder are listed once for all its companions
    /// (finding Q1): the listings of a cleaning of a folder of fifty pairs
    /// do not grow with the pairs.
    fn listings_per_folder<B: Backend + Copy>(backend: B) {
        let mut spec = Vec::new();
        for index in 0..50 {
            spec.push(format!("f{index:02}.txt"));
            spec.push(format!("._f{index:02}.txt"));
        }
        let names: Vec<&str> = spec.iter().map(String::as_str).collect();
        let (_guard, root) = tree(&names);
        let listings = std::rc::Rc::new(std::cell::Cell::new(0));
        let counted = std::rc::Rc::clone(&listings);
        let counting = Faulty::new(backend).on(move |op, _| {
            if op == Op::List {
                counted.set(counted.get() + 1);
            }
            None
        });
        for remove in [false, true] {
            listings.set(0);
            let (result, _) = cleaning(
                &counting,
                &root,
                mac(Options::new()),
                remove,
                Pending::none(),
            );
            assert_eq!(result.expect("cleaned"), CleanOutcome::default());
            assert!(listings.get() <= 2, "{} listings", listings.get());
        }
    }
    both_backends!(
        /// A folder is listed once for all its companions.
        folders_are_listed_once_for_their_companions => listings_per_folder
    );

    /// A target below a parent that is a root of the system by its
    /// identity, whatever its path, is refused, and nothing is removed
    /// (finding S1: a Linux bind mount of `/`, the data volume of macOS);
    /// staged with the identity of the test's own folder given as a root of
    /// the system, on every platform. A root whose identity is unknown
    /// refuses nothing.
    fn system_volumes<B: Backend + Copy>(backend: B) {
        let (_guard, root) = tree(&["a.temp"]);
        let identity = backend.stat_path(&root).expect("its status").identity();
        let target = walk::resolve(&root).expect("resolved");
        let clean_among = |systems: &[SystemRoot], remove: bool| {
            below(
                &backend,
                &root,
                &target,
                mac(Options::new()),
                Listed {
                    pending: Pending::none(),
                    systems,
                    protected: &Protected::default(),
                },
                Cleaned {
                    remove,
                    report: &mut |_| {},
                    stop: walk::NEVER,
                },
            )
        };
        let itself = [SystemRoot {
            key: None,
            identity,
        }];
        for remove in [false, true] {
            let refused = clean_among(&itself, remove);
            if identity.device.is_some() && identity.inode.is_some() {
                assert!(
                    matches!(&refused, Err(JetsamError::Io { path, source }) if path == &root && source.to_string() == SYSTEM_VOLUME_CLEANED && source.kind() == io::ErrorKind::InvalidInput),
                    "{refused:?}"
                );
            } else {
                assert!(refused.is_ok(), "{refused:?}");
            }
        }
        assert!(root.join("a.temp").exists() || identity.inode.is_none());
        let unknown = [SystemRoot {
            key: None,
            identity: Identity::UNKNOWN,
        }];
        assert!(clean_among(&unknown, false).is_ok());
    }
    both_backends!(
        /// The roots of the system are refused by their identity.
        system_volumes_are_refused_by_identity => system_volumes
    );

    /// Whether an identity is a root of the system's: both known and the
    /// same, device and inode.
    #[test]
    fn system_volumes_are_compared_by_known_identities() {
        let root = |device, inode| SystemRoot {
            key: None,
            identity: Identity { device, inode },
        };
        let known = Identity {
            device: Some(1),
            inode: Some(2),
        };
        assert!(is_system_volume(known, &[root(Some(1), Some(2))]));
        assert!(!is_system_volume(known, &[root(Some(1), Some(3))]));
        assert!(!is_system_volume(known, &[root(Some(9), Some(2))]));
        assert!(!is_system_volume(known, &[root(None, Some(2))]));
        assert!(!is_system_volume(known, &[root(Some(1), None)]));
        assert!(!is_system_volume(Identity::UNKNOWN, &[root(None, None)]));
        assert!(!is_system_volume(known, &[]));
    }

    /// On macOS the root of the data volume is refused by its identity,
    /// checked only (nothing is ever removed from it by a test), and so is
    /// the root of the system under any path that leads to it.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_data_volume_is_refused_on_macos() {
        let checked = crate::check_clean("/System/Volumes/Data", &Options::new());
        assert!(
            matches!(&checked, Err(JetsamError::Io { source, .. }) if source.to_string() == SYSTEM_VOLUME_CLEANED),
            "{checked:?}"
        );
    }

    /// Each file is reported as the cleaning removes it (or, in the check,
    /// finds that it would), in the order of the outcome.
    fn reports<B: Backend + Copy>(backend: B) {
        for remove in [false, true] {
            let (_guard, root) = tree(&["a.temp", "b.temp", "keep.txt", "._a.temp"]);
            let (result, reported) = cleaning(
                &backend,
                &root,
                mac(Options::new()),
                remove,
                Pending::none(),
            );
            let cleaned = result.expect("cleaned");
            assert_eq!(cleaned.removed, reported);
            assert_eq!(reported.len(), 3);
        }
    }
    both_backends!(
        /// Each file is reported as it goes.
        cleanings_report_each_file_as_it_goes => reports
    );

    /// The check of a cleaning reports a folder that this process may not
    /// write as such (the system's own words), not as a denial blamed on an
    /// access control list. The superuser may write every folder.
    #[cfg(unix)]
    fn plain_permissions<B: Backend + Copy>(backend: B) {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            return;
        }
        let (_guard, root) = tree(&["a.temp"]);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).expect("chmod 555");
        let (checked, _) = cleaning(&backend, &root, mac(Options::new()), false, Pending::none());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        // The path-based backend cannot ask beforehand, and predicts
        // nothing; the descriptor backend says what the system says.
        if let Err(JetsamError::IncompleteClean { failures, .. }) = &checked {
            assert!(
                matches!(&failures[..], [JetsamError::Io { source, .. }] if source.kind() == io::ErrorKind::PermissionDenied && source.to_string() != crate::remove_empty::backend::DENIED),
                "{failures:?}"
            );
        } else {
            assert_eq!(
                checked.expect("checked").removed,
                [root.join("a.temp")],
                "only a backend that cannot ask predicts nothing"
            );
        }
    }
    #[cfg(unix)]
    both_backends!(
        /// The check names a plain lack of permission as such.
        checks_name_plain_permissions => plain_permissions
    );
}

mod second_review {
    //! Tests of the fixes of the second hostile review of 0.4.0 in the
    //! removal and the cleaning, against every backend: companions grouped
    //! by what their names are, so that each is judged after what it
    //! accompanies; the companion of a file or a folder on the list of
    //! reboot operations kept inside a junk folder too (L1); the companion
    //! of a listed folder kept; and the deletion of a companion bound to its
    //! times only where its content released it.

    use std::rc::Rc;

    use super::reading::appledouble_file;
    use super::*;
    use crate::clean::CleanOutcome;
    use crate::remove_empty::clean::run_listed as clean_listed;

    /// The cleaning of `root` through `backend` as `judge` judges, with the
    /// list `pending`, removing or checking, telling no one.
    fn cleaning<B: Backend>(
        backend: &B,
        root: &Path,
        judge: Judge,
        remove: bool,
        pending: Pending,
    ) -> crate::error::Result<CleanOutcome> {
        clean_listed(
            backend,
            root,
            judge,
            remove,
            pending,
            &mut |_| {},
            walk::NEVER,
        )
    }

    /// The operations that a recording saw, each with the name it concerned,
    /// in order.
    type Recorded = Rc<RefCell<Vec<(Op, OsString)>>>;

    /// `backend`, recording the name of every file it unlinks, in order,
    /// and of every entry it examines (`stat_at`), in order.
    fn recording<B: Backend>(backend: B) -> (Faulty<B>, Recorded) {
        let operations = Rc::new(RefCell::new(Vec::new()));
        let seen = Rc::clone(&operations);
        let recorder = Faulty::new(backend).on(move |op, name| {
            if matches!(op, Op::Unlink | Op::StatAt) {
                seen.borrow_mut().push((op, name.to_owned()));
            }
            None
        });
        (recorder, operations)
    }

    /// The names that a recording saw for `wanted`, in order.
    fn names_of(operations: &[(Op, OsString)], wanted: Op) -> Vec<OsString> {
        operations
            .iter()
            .filter(|(op, _)| *op == wanted)
            .map(|(_, name)| name.clone())
            .collect()
    }

    /// The reviewer's tree (traced with a spy on `unlinkat`): companions
    /// whose own names an unsafe rule classifies (`._a.TMP`, `._x.tmp`),
    /// and one that is plainly a companion (`._Thumbs.db`), with their
    /// files.
    const TRACED: [&str; 6] = [
        "._a.TMP",
        "._x.tmp",
        "Thumbs.db",
        "a.TMP",
        "x.tmp",
        "._Thumbs.db",
    ];

    /// The order in which they must go: the ordinary entries first, in
    /// bytewise order, then the companions, in bytewise order. Before the
    /// fix the cleaning went `._a.TMP ._x.tmp Thumbs.db a.TMP x.tmp
    /// ._Thumbs.db`.
    const TRACED_ORDER: [&str; 6] = [
        "Thumbs.db",
        "a.TMP",
        "x.tmp",
        "._Thumbs.db",
        "._a.TMP",
        "._x.tmp",
    ];

    /// The same, with backups that the unsafe option lets go, which no age
    /// binds (so that a backend that reads no identity deletes them too).
    const BACKUPS: [&str; 6] = [
        "._a.BAK",
        "._x.bak",
        "Thumbs.db",
        "a.BAK",
        "x.bak",
        "._Thumbs.db",
    ];

    /// The order in which the backups and their companions must go.
    const BACKUPS_ORDER: [&str; 6] = [
        "Thumbs.db",
        "a.BAK",
        "x.bak",
        "._Thumbs.db",
        "._a.BAK",
        "._x.bak",
    ];

    /// Every companion is removed after what it accompanies, by the removal
    /// and by the cleaning, whatever its own name's rules say of it (the
    /// second hostile review of 0.4.0: grouped by their verdicts, `._x.tmp`
    /// and `._a.TMP` were ordinary entries, removed before their files);
    /// on macOS and elsewhere; the reviewer's own tree where the backend
    /// binds the deletion of an old `.tmp` (see [`deletes_bound`]).
    fn companions_after_their_files<B: Backend + Copy>(backend: B) {
        let allowing = Options::new().allow_unsafe(true);
        let mut cases = vec![
            (BACKUPS, BACKUPS_ORDER, mac(allowing)),
            (BACKUPS, BACKUPS_ORDER, settled(allowing)),
        ];
        if deletes_bound(&backend) {
            let old = later(Options::new(), 721);
            cases.push((TRACED, TRACED_ORDER, old));
            cases.push((TRACED, TRACED_ORDER, Judge { host: None, ..old }));
        }
        for (names, order, judge) in cases {
            let wanted: Vec<OsString> = order.iter().map(OsString::from).collect();
            let (_guard, root) = tree(&names);
            let (recorder, operations) = recording(backend);
            let removed = walk::run(&recorder, &root, judge, true).expect("removed");
            assert_eq!(counts(removed), (1, 6));
            assert_eq!(names_of(&operations.borrow(), Op::Unlink), wanted);
            let (_guard, root) = tree(&names);
            let (recorder, operations) = recording(backend);
            let cleaned =
                cleaning(&recorder, &root, judge, true, Pending::none()).expect("cleaned");
            let shown: Vec<PathBuf> = order.iter().map(|name| root.join(name)).collect();
            assert_eq!(cleaned.removed, shown);
            assert_eq!(names_of(&operations.borrow(), Op::Unlink), wanted);
        }
    }
    both_backends!(
        /// Companions go after what they accompany, whatever their verdicts.
        companions_go_after_what_they_accompany => companions_after_their_files
    );

    /// A name is grouped by what it is: a companion whatever its own rules
    /// say of it, on every platform; a describer by its rule; anything else
    /// ordinary.
    #[test]
    fn names_are_grouped_by_what_they_are() {
        use walk::{Group, group};
        for host in [Some(Platform::MacOs), None] {
            for name in [
                "._x",
                "._x.tmp",
                "._a.TMP",
                "._a.bak",
                "._Thumbs.db",
                "._notes.md.swn",
                "._sync_abc.db",
            ] {
                assert_eq!(group(name.as_bytes(), host), Group::Companion, "{name}");
            }
            for name in ["x.tmp", "a.bak", "._", "._.", "notes", "Thumbs.db"] {
                assert_eq!(group(name.as_bytes(), host), Group::Ordinary, "{name}");
            }
            assert_eq!(group(b"@eaDir", host), Group::Describer);
        }
        assert_eq!(group(b".DS_Store", Some(Platform::MacOs)), Group::Describer);
        assert_eq!(group(b".DS_Store", None), Group::Ordinary);
    }

    /// The reviewer's tree for L1 inside a junk folder: a listed
    /// `setup.dll` and its companion, which holds a real fork, in a
    /// `__pycache__`, with a file that is junk there.
    const JUNK_FOLDER: [&str; 3] = ["__pycache__/", "__pycache__/setup.dll", "__pycache__/x.pyc"];

    /// Inside a junk folder the companion of a listed file stays, by the
    /// cleaning and the removal, on macOS and elsewhere (the second hostile
    /// review of 0.4.0: the cleaning removed `__pycache__/._setup.dll`); the
    /// removal refuses the listed file in both phases, so that the junk
    /// folder is not removed whole, and nothing is removed; where the file
    /// arrives after the check (listed by its path), the removal looks for
    /// it just before the companion's unlink, and stops, the companion
    /// kept; a failure to look keeps the companion and is reported. Where
    /// the list names nothing, nothing is looked at (one examination of
    /// `setup.dll`, its own; with the list, two).
    fn listed_in_junk_folders<B: Backend + Copy>(backend: B) {
        let fork = appledouble_file(Some(b"a real resource fork"));
        for judge in [
            mac(Options::new().recursive(true)),
            settled(Options::new().recursive(true)),
        ] {
            let (_guard, root) = tree(&JUNK_FOLDER);
            let companion = root.join("__pycache__/._setup.dll");
            fs::write(&companion, &fork).expect("write the companion");
            let file = root.join("__pycache__/setup.dll");
            let pending = listing(&backend, &file);
            for remove in [false, true] {
                let cleaned =
                    cleaning(&backend, &root, judge, remove, pending.clone()).expect("cleaned");
                assert_eq!(cleaned.removed, [root.join("__pycache__/x.pyc")]);
            }
            assert!(companion.exists() && file.exists());
            for remove in [false, true] {
                let refused = walk::run_listed(&backend, &root, judge, remove, pending.clone());
                assert!(
                    matches!(&refused, Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::PendingReboot }) if path == &file),
                    "{refused:?}"
                );
            }
            assert!(companion.exists() && file.exists());
            // Nothing looked at where the list names nothing; the file and
            // its companion then go (the check counts them; x.pyc is gone).
            for (pending, looks, removed) in [(pending, 2, 0), (Pending::none(), 1, 2)] {
                let (recorder, operations) = recording(backend);
                let cleaned = cleaning(&recorder, &root, judge, false, pending).expect("checked");
                assert_eq!(cleaned.removed.len(), removed);
                let examined = names_of(&operations.borrow(), Op::StatAt);
                let of_file = examined.iter().filter(|name| *name == "setup.dll").count();
                assert_eq!(of_file, looks);
            }
        }
        // The listed file arriving after the check, and a look that fails.
        for fails in [false, true] {
            let (_guard, root) = tree(&["__pycache__/", "__pycache__/setup.dll"]);
            let companion = root.join("__pycache__/._setup.dll");
            fs::write(&companion, &fork).expect("write the companion");
            let file = root.join("__pycache__/setup.dll");
            let pending = listing_by_path(&file);
            fs::remove_file(&file).expect("remove the file until it arrives");
            let mut arrived = false;
            let arriving = Faulty::new(backend).on(move |op, name| {
                if op == Op::StatAt && name == OsStr::new("setup.dll") && !arrived {
                    arrived = true;
                    if fails {
                        return Some(error(io::ErrorKind::PermissionDenied));
                    }
                    fs::write(&file, b"").expect("the file arrives");
                }
                None
            });
            let judge = settled(Options::new().recursive(true));
            let result = walk::run_listed(&arriving, &root, judge, true, pending);
            if fails {
                assert!(
                    matches!(&result, Err(JetsamError::Io { path, source }) if path == &companion && source.kind() == io::ErrorKind::PermissionDenied),
                    "{result:?}"
                );
            } else {
                assert!(
                    matches!(&result, Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::Accompanies(_) }) if path == &companion),
                    "{result:?}"
                );
            }
            assert!(companion.exists());
        }
        // An orphaned companion inside a junk folder goes, whatever the list
        // names elsewhere: the look finds nothing beside it.
        let elsewhere_listed = |root: &Path| {
            let units: Vec<u16> = root
                .with_file_name("elsewhere.dll")
                .to_string_lossy()
                .encode_utf16()
                .collect();
            Pending::of(&[units], |_| None)
        };
        let (_guard, root) = tree(&["__pycache__/", "__pycache__/._gone.pyc"]);
        let judge = settled(Options::new().recursive(true));
        let removed = walk::run_listed(&backend, &root, judge, true, elsewhere_listed(&root))
            .expect("removed");
        assert_eq!(counts(removed), (2, 1));
        let (_guard, root) = tree(&["__pycache__/", "__pycache__/._gone.pyc"]);
        let cleaned =
            cleaning(&backend, &root, judge, true, elsewhere_listed(&root)).expect("cleaned");
        assert_eq!(cleaned.removed, [root.join("__pycache__/._gone.pyc")]);
        // In the cleaning, a look that fails keeps the companion, and is
        // reported with it.
        let (_guard, root) = tree(&JUNK_FOLDER);
        let companion = root.join("__pycache__/._setup.dll");
        fs::write(&companion, &fork).expect("write the companion");
        let pending = listing(&backend, &root.join("__pycache__/setup.dll"));
        let failing = Faulty::new(backend).on(|op, name| {
            (op == Op::StatAt && name == OsStr::new("setup.dll"))
                .then(|| error(io::ErrorKind::PermissionDenied))
        });
        let judge = settled(Options::new().recursive(true));
        let failed = cleaning(&failing, &root, judge, true, pending);
        assert!(
            matches!(&failed, Err(JetsamError::IncompleteClean { cleaned, failures })
                if cleaned.removed == [root.join("__pycache__/x.pyc")]
                    && failures.iter().any(|failure| matches!(failure, JetsamError::Io { path, .. } if path == &companion))),
            "{failed:?}"
        );
        assert!(companion.exists());
    }
    both_backends!(
        /// Inside a junk folder the companion of a listed file stays.
        companions_of_listed_files_stay_inside_junk_folders => listed_in_junk_folders
    );

    /// The list naming the folder `folder` as the system writes it (see
    /// [`entry_naming`]) and its list is read: examined through `backend`
    /// as a folder, and resolved to its final path (as
    /// `crate::pending::prepare` does).
    fn listing_folder<B: Backend>(backend: &B, folder: &Path) -> Pending {
        let units = entry_naming(folder);
        Pending::examined(
            &[units],
            |path| {
                backend
                    .stat_path(path)
                    .map(|meta| (meta.identity(), meta.kind == FileKind::Directory))
            },
            |path| fs::canonicalize(path).ok(),
        )
    }

    /// The companion of a folder on the list of reboot operations stays, as
    /// the files inside the folder do (the second hostile review of 0.4.0:
    /// off macOS the cleaning read `._Staged` and removed it), beside the
    /// folder and inside a junk folder, recursive or not; and in the
    /// removal, where the folder arrives after the check (listed by its
    /// path), the companion is kept and the removal stops.
    fn listed_folders_keep_their_companions<B: Backend + Copy>(backend: B) {
        let empty = appledouble_file(None);
        for (base, recursive) in [("", false), ("", true), ("__pycache__/", true)] {
            let folder = format!("{base}Staged/");
            let inside = format!("{base}Staged/lib.dll");
            let (_guard, root) = tree(&["__pycache__/", &folder, &inside]);
            let companion = root.join(format!("{base}._Staged"));
            fs::write(&companion, &empty).expect("write the companion");
            let pending = listing_folder(&backend, &root.join(format!("{base}Staged")));
            for judge in [mac(Options::new()), settled(Options::new())] {
                let judge = Judge {
                    options: judge.options.recursive(recursive),
                    ..judge
                };
                let cleaned =
                    cleaning(&backend, &root, judge, true, pending.clone()).expect("cleaned");
                assert_eq!(cleaned, CleanOutcome::default(), "{base} {recursive}");
            }
            assert!(companion.exists() && root.join(&inside).exists());
        }
        // The removal: the folder arrives just before the companion's
        // unlink.
        let (_guard, root) = tree(&["Staged/"]);
        let companion = root.join("._Staged");
        fs::write(&companion, &empty).expect("write the companion");
        let folder = root.join("Staged");
        let pending = listing_by_path(&folder);
        fs::remove_dir(&folder).expect("remove the folder until it arrives");
        let mut arrived = false;
        let arriving = Faulty::new(backend).on(move |op, name| {
            if op == Op::StatAt && name == OsStr::new("Staged") && !arrived {
                arrived = true;
                fs::create_dir(&folder).expect("the folder arrives");
            }
            None
        });
        let result = walk::run_listed(&arriving, &root, settled(Options::new()), true, pending);
        assert!(
            matches!(&result, Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::Accompanies(_) }) if path == &companion),
            "{result:?}"
        );
        assert!(companion.exists());
    }
    both_backends!(
        /// Listed folders keep their companions.
        companions_of_listed_folders_stay => listed_folders_keep_their_companions
    );

    /// A companion whose file is gone is judged by its name alone, and its
    /// deletion is not bound to its times: the removal deletes it as the
    /// cleaning does, on every backend, one that reads no identity
    /// included (the second hostile review of 0.4.0: off macOS the removal
    /// bound every companion, and refused, with no identity, the orphan
    /// that the cleaning deleted). One that its content releases (read off
    /// macOS beside a file that arrived after the check) is bound, and is
    /// kept where no identity can be had.
    fn orphans_are_judged_by_name<B: Backend + Copy>(backend: B) {
        let blind = |backend: B| {
            Faulty::new(backend).meta(|_, _, mut meta| {
                meta.inode = None;
                meta
            })
        };
        let fork = appledouble_file(Some(b"a real resource fork"));
        for judge in [elsewhere(Options::new()), settled(Options::new())] {
            let (_guard, root) = tree(&[]);
            fs::write(root.join("._gone.txt"), &fork).expect("write the companion");
            let removed = walk::run(&blind(backend), &root, judge, true).expect("removed");
            assert_eq!(counts(removed), (1, 1));
            let (_guard, root) = tree(&[]);
            fs::write(root.join("._gone.txt"), &fork).expect("write the companion");
            let cleaned =
                cleaning(&blind(backend), &root, judge, true, Pending::none()).expect("cleaned");
            assert_eq!(cleaned.removed, [root.join("._gone.txt")]);
        }
        if backend.pins_folders() {
            return;
        }
        let (_guard, root) = tree(&[]);
        let companion = root.join("._a.txt");
        fs::write(&companion, appledouble_file(None)).expect("write the companion");
        let file = root.join("a.txt");
        let mut arrived = false;
        let arriving = Faulty::new(backend)
            .on(move |op, name| {
                if op == Op::StatAt && name == OsStr::new("a.txt") && !arrived {
                    arrived = true;
                    fs::write(&file, b"").expect("the file arrives");
                }
                None
            })
            .meta(|_, _, mut meta| {
                meta.inode = None;
                meta
            });
        let result = walk::run(&arriving, &root, settled(Options::new()), true);
        assert!(result.as_ref().is_err_and(unidentified), "{result:?}");
        assert!(companion.exists());
    }
    both_backends!(
        /// Orphaned companions are judged by their names alone.
        orphaned_companions_are_judged_by_their_names => orphans_are_judged_by_name
    );

    /// The 8.3 short form of the existing path `path`, as `cmd` gives it
    /// (`%~sI`, through `GetShortPathNameW`); `None` where it has none other
    /// than itself (8.3 names disabled on the volume) or `cmd` cannot say.
    #[cfg(windows)]
    fn short_form(path: &Path) -> Option<PathBuf> {
        use std::os::windows::process::CommandExt as _;
        let output = std::process::Command::new("cmd")
            .raw_arg(format!(
                "/d /c for %I in (\"{}\") do @echo %~sI",
                path.display()
            ))
            .output()
            .ok()?;
        let short = PathBuf::from(String::from_utf8(output.stdout).ok()?.trim());
        (output.status.success() && short != path && short.is_dir()).then_some(short)
    }

    /// Another spelling of the existing folder `long`, which is not its
    /// final path: on Windows its 8.3 short form (see [`short_form`]),
    /// `None` where the volume makes none; on Unix a symbolic link to it,
    /// made beside it, the same kind of other spelling (`/var` for
    /// `/private/var` on macOS is one), so that every platform tests that
    /// listed entries hold through it.
    #[cfg_attr(
        unix,
        expect(
            clippy::unnecessary_wraps,
            reason = "the signature is that of Windows, where a volume may make no short names"
        )
    )]
    fn other_spelling(long: &Path) -> Option<PathBuf> {
        #[cfg(windows)]
        {
            short_form(long)
        }
        #[cfg(unix)]
        {
            let alias = long.with_file_name("alias");
            std::os::unix::fs::symlink(long, &alias).expect("a link");
            Some(alias)
        }
    }

    /// The list of reboot operations naming `paths` as the system writes and
    /// reads them: each written as `MoveFileEx` writes it (see
    /// [`entry_naming`]), examined through `backend` (its identity, and
    /// whether it is a folder) and made final, as `crate::pending::prepare`
    /// does.
    fn listing_as_read<B: Backend>(backend: &B, paths: &[PathBuf]) -> Pending {
        let entries: Vec<Vec<u16>> = paths.iter().map(|path| entry_naming(path)).collect();
        Pending::examined(
            &entries,
            |path| {
                backend
                    .stat_path(path)
                    .map(|meta| (meta.identity(), meta.kind == FileKind::Directory))
            },
            |path| fs::canonicalize(path).ok(),
        )
    }

    /// Listed entries hold whatever form either side is written in: a
    /// folder reached by another spelling than its final path (on Windows
    /// its 8.3 short form, on Unix a symbolic link: see [`other_spelling`]),
    /// the list naming its entries through the other spelling and the tree
    /// walked through the final one, and the reverse (installers write short
    /// names, and a target may be given so; the continuous integration of
    /// the second hostile review of 0.4.0 ran under `RUNNER~1`). Each judged
    /// with the backend's identities, and without them (every status's inode
    /// taken away), so that the final paths alone decide: a listed file in a
    /// junk folder and its companion, which holds a fork; a file listed
    /// while absent, arriving after the list was read (its folders resolved
    /// through their final path); a file listed while present and replaced
    /// after, another identity; a listed folder, its contents and its
    /// companion. The cleaning keeps them all, and removes the junk beside
    /// them; the removal refuses the tree. Skipped, and said so, where the
    /// volume of Windows makes no 8.3 names.
    fn other_spellings<B: Backend + Copy>(backend: B) {
        let (_guard, base) = tree(&["Long folder name for short names/"]);
        let long = base.join("Long folder name for short names");
        let Some(short) = other_spelling(&long) else {
            eprintln!(
                "skipped: the volume of {} makes no 8.3 short names",
                long.display()
            );
            return;
        };
        let fork = appledouble_file(Some(b"a real resource fork"));
        let empty = appledouble_file(None);
        let blind = Faulty::new(backend).meta(|_, _, mut meta| {
            meta.inode = None;
            meta
        });
        let cases = [(&short, &long), (&long, &short)];
        for (index, (listed_side, cleaned_side)) in cases.into_iter().enumerate() {
            for identities in [true, false] {
                let case = format!("c{index}{}", u8::from(identities));
                let made = long.join(&case);
                for folder in ["__pycache__", "Staged"] {
                    fs::create_dir_all(made.join(folder)).expect("a folder");
                }
                for (name, content) in [
                    ("__pycache__/setup.dll", &b""[..]),
                    ("__pycache__/._setup.dll", &fork),
                    ("__pycache__/x.pyc", b""),
                    ("__pycache__/swap.dll", b"before"),
                    ("Staged/lib.dll", b""),
                    ("._Staged", &empty),
                ] {
                    fs::write(made.join(name), content).expect("a file");
                }
                let listed_root = listed_side.join(&case);
                let pending = listing_as_read(
                    &backend,
                    &[
                        listed_root.join("__pycache__").join("setup.dll"),
                        listed_root.join("__pycache__").join("new.dll"),
                        listed_root.join("__pycache__").join("swap.dll"),
                        listed_root.join("Staged"),
                    ],
                );
                // After the list is read: new.dll arrives, with its
                // companion, and swap.dll is replaced by another file.
                fs::write(made.join("__pycache__/new.dll"), b"").expect("arrives");
                fs::write(made.join("__pycache__/._new.dll"), &fork).expect("arrives");
                fs::remove_file(made.join("__pycache__/swap.dll")).expect("replaced");
                fs::write(made.join("__pycache__/swap.dll"), b"after").expect("replaced");
                let root = cleaned_side.join(&case);
                let judge = settled(Options::new().recursive(true));
                let removed = if identities {
                    walk::run_listed(&backend, &root, judge, true, pending.clone())
                } else {
                    walk::run_listed(&blind, &root, judge, true, pending.clone())
                };
                assert!(
                    matches!(
                        &removed,
                        Err(JetsamError::ContainsNonJunk {
                            reason: NonJunkReason::PendingReboot,
                            ..
                        })
                    ),
                    "{case}: {removed:?}"
                );
                let cleaned = if identities {
                    cleaning(&backend, &root, judge, true, pending)
                } else {
                    cleaning(&blind, &root, judge, true, pending)
                };
                assert_eq!(
                    cleaned.expect("cleaned").removed,
                    [root.join("__pycache__").join("x.pyc")],
                    "{case}"
                );
                for kept in [
                    "__pycache__/setup.dll",
                    "__pycache__/._setup.dll",
                    "__pycache__/new.dll",
                    "__pycache__/._new.dll",
                    "__pycache__/swap.dll",
                    "Staged/lib.dll",
                    "._Staged",
                ] {
                    assert!(made.join(kept).exists(), "{case}: {kept}");
                }
            }
        }
    }
    both_backends!(
        /// Listed entries hold through other spellings (8.3 short names on
        /// Windows, links on Unix), either way.
        listed_entries_hold_through_other_spellings => other_spellings
    );

    /// A listed folder given as the target of a removal under its 8.3 short
    /// form, or listed so and given by its long name: refused, by its
    /// identity, and by its final path where no identity settles it (every
    /// status's inode taken away). On Windows alone: on Unix the other
    /// spelling is a link, which a removal refuses as its target whatever
    /// the list says. Skipped, and said so, where the volume makes no 8.3
    /// names.
    #[cfg(windows)]
    fn targets_under_short_names<B: Backend + Copy>(backend: B) {
        let (_guard, base) = tree(&["Long folder name for short names/"]);
        let long = base.join("Long folder name for short names");
        let Some(short) = short_form(&long) else {
            eprintln!(
                "skipped: the volume of {} makes no 8.3 short names",
                long.display()
            );
            return;
        };
        let blind = Faulty::new(backend).meta(|_, _, mut meta| {
            meta.inode = None;
            meta
        });
        for (listed, target) in [(&long, &short), (&short, &long)] {
            let pending = listing_as_read(&backend, std::slice::from_ref(listed));
            let judge = settled(Options::new().recursive(true));
            let identified = walk::run_listed(&backend, target, judge, false, pending.clone());
            let by_path = walk::run_listed(&blind, target, judge, false, pending);
            for refused in [identified, by_path] {
                assert!(
                    matches!(&refused, Err(JetsamError::ContainsNonJunk { path, reason: NonJunkReason::PendingReboot }) if path == target),
                    "{}: {refused:?}",
                    target.display()
                );
            }
        }
    }
    #[cfg(windows)]
    both_backends!(
        /// Listed targets are refused under their short names, either way.
        listed_targets_are_refused_under_short_names => targets_under_short_names
    );
}

mod system_folders {
    //! Tests of the owner's decision S2: the folders of the operating system
    //! and of installed software, refused as targets by a removal and a
    //! cleaning and never entered by a walk, against every backend, with the
    //! folders injected (the test's own folders given as folders of the
    //! system); the lists of the platforms as data; and the real folders,
    //! through checks alone, where that is harmless.

    use super::*;
    use crate::clean::CleanOutcome;
    use crate::remove_empty::clean::{Cleaned, Listed, below};
    #[cfg(target_os = "linux")]
    use crate::remove_empty::system_folders::magic_of;
    use crate::remove_empty::system_folders::{
        ADMINISTRATIVE_SHARES, FUSE, GVFS, Guarded, KIO_FUSE, LINUX, LINUX_EXCEPTED, LOCAL_SERVERS,
        MACOS, MACOS_EXCEPTED, Mirror, Mount, Protected, Shares, Statfs, UNDESCRIBED, UNEXAMINED,
        UNTOLD, WINDOWS_STANDARD, WINDOWS_VARIABLES, examine, filesystem_of, folder_words,
        fuse_share, gvfs_share, installation_root, installation_words, installed, key_of, kind_of,
        kind_of_magic, kio_share, mirrored, mounted_words, mounts_of, named_folders, shared,
        shared_words, source_share, standard, unplaced_words, windows_folders,
    };

    /// The folders `folders`, and the excepted folders `excepted`, as the
    /// module sees the real ones.
    fn guarded(folders: &[PathBuf], excepted: &[PathBuf]) -> Protected {
        Protected::seen(folders, excepted, examine)
    }

    /// The recursive cleaning (or check) of `path` through `backend`, with
    /// the folders of the system `protected`.
    fn cleaning<B: Backend>(
        backend: &B,
        path: &Path,
        protected: &Protected,
        remove: bool,
    ) -> crate::error::Result<CleanOutcome> {
        below(
            backend,
            path,
            &walk::resolve(path).expect("resolved"),
            mac(Options::new().recursive(true)),
            Listed {
                pending: Pending::none(),
                systems: &[],
                protected,
            },
            Cleaned {
                remove,
                report: &mut |_| {},
                stop: walk::NEVER,
            },
        )
    }

    /// The recursive removal (or check) of `path` through `backend`, with
    /// the folders of the system `protected`.
    fn removal<B: Backend>(
        backend: &B,
        path: &Path,
        protected: &Protected,
        remove: bool,
    ) -> crate::error::Result<RemoveOutcome> {
        walk::run_guarded(
            backend,
            path,
            mac(Options::new().recursive(true)),
            remove,
            Pending::none(),
            protected,
            walk::NEVER,
        )
    }

    /// Whether `result` is the refusal of the folder of the system `folder`.
    fn refused_for<T: std::fmt::Debug>(result: &crate::error::Result<T>, folder: &Path) -> bool {
        matches!(result, Err(JetsamError::Io { source, .. })
            if source.kind() == io::ErrorKind::InvalidInput && source.to_string() == folder_words(folder))
    }

    /// A target that is, or lies inside, a folder of the system is refused
    /// by a cleaning and a removal, in both phases, naming that folder, and
    /// nothing is removed; an excepted folder inside it, and anything inside
    /// that, stays cleanable; a folder of one's own is cleaned and removed.
    fn targets<B: Backend + Copy>(backend: B) {
        let (_guard, root) = tree(&[
            "sys/",
            "sys/inside/",
            "sys/inside/a.temp",
            "sys/kept/",
            "sys/kept/deep/",
            "sys/kept/deep/b.temp",
            "mine/",
            "mine/c.temp",
        ]);
        let sys = root.join("sys");
        let protected = guarded(std::slice::from_ref(&sys), &[sys.join("kept")]);
        for remove in [false, true] {
            for target in [sys.clone(), sys.join("inside")] {
                let cleaned = cleaning(&backend, &target, &protected, remove);
                assert!(refused_for(&cleaned, &sys), "{target:?}: {cleaned:?}");
                let removed = removal(&backend, &target, &protected, remove);
                assert!(refused_for(&removed, &sys), "{target:?}: {removed:?}");
            }
            assert!(sys.join("inside").join("a.temp").exists());
            let deep = sys.join("kept").join("deep");
            let cleaned = cleaning(&backend, &deep, &protected, remove).expect("cleaned");
            assert_eq!(cleaned.removed, [deep.join("b.temp")]);
            let cleaned = cleaning(&backend, &sys.join("kept"), &protected, remove);
            assert!(cleaned.is_ok(), "{cleaned:?}");
        }
        let mine = root.join("mine");
        let removed = removal(&backend, &mine, &protected, true).expect("removed");
        assert_eq!(removed.files_removed, 1);
        assert!(!mine.exists());
    }
    both_backends!(
        /// Targets that are, or lie inside, folders of the system are
        /// refused, but in an excepted folder.
        folders_of_the_system_are_refused_as_targets => targets
    );

    /// The identity of a folder above the target decides, whatever its path
    /// (a link, a firmlink, a bind mount or a `subst` drive changes the path
    /// and not the identity), and so does the canonical path, whatever the
    /// identity (where none can be had).
    fn identities_and_paths<B: Backend + Copy>(backend: B) {
        let (_guard, root) = tree(&["sys/", "sys/inside/"]);
        let sys = root.join("sys");
        let inside = sys.join("inside");
        let by_identity = Protected {
            folders: vec![Guarded {
                shown: PathBuf::from("elsewhere"),
                key: b"nothing of this tree".to_vec(),
                identity: examine(&sys).expect("examined"),
            }],
            ..Protected::default()
        };
        let cleaned = cleaning(&backend, &inside, &by_identity, false);
        assert!(refused_for(&cleaned, Path::new("elsewhere")), "{cleaned:?}");
        let canonical = fs::canonicalize(&sys).expect("canonical");
        let by_path = Protected {
            folders: vec![Guarded {
                shown: sys.clone(),
                key: key_of(canonical.as_os_str().as_encoded_bytes(), cfg!(windows)),
                identity: Identity::UNKNOWN,
            }],
            ..Protected::default()
        };
        let removed = removal(&backend, &inside, &by_path, false);
        assert!(refused_for(&removed, &sys), "{removed:?}");
    }
    both_backends!(
        /// Folders of the system are recognised by identity and by path.
        folders_of_the_system_are_recognised_by_identity_and_path => identities_and_paths
    );

    /// A folder of the system met inside a tree, by its identity, is never
    /// entered: a cleaning leaves it as it is, and a removal refuses the
    /// tree, removing nothing. A backend that reads no identity (the
    /// path-based one on Windows) cannot recognise it inside a walk.
    fn never_entered<B: Backend + Copy>(backend: B) {
        let (_guard, root) = tree(&["a.temp", "sys/", "sys/b.temp"]);
        let sys = root.join("sys");
        let known = backend
            .stat_path(&sys)
            .expect("its status")
            .identity()
            .known();
        let protected = guarded(std::slice::from_ref(&sys), &[]);
        let cleaned = cleaning(&backend, &root, &protected, true).expect("cleaned");
        if known {
            assert_eq!(cleaned.removed, [root.join("a.temp")]);
            assert!(sys.join("b.temp").exists());
        } else {
            assert_eq!(cleaned.removed.len(), 2);
        }
        fs::write(root.join("a.temp"), b"").expect("make it again");
        fs::write(sys.join("b.temp"), b"").expect("make it again");
        let removed = removal(&backend, &root, &protected, true);
        if known {
            assert!(
                matches!(&removed, Err(JetsamError::Io { path, source })
                    if path == &sys && source.to_string() == folder_words(&sys)),
                "{removed:?}"
            );
            assert!(root.join("a.temp").exists() && sys.join("b.temp").exists());
        } else {
            assert!(removed.is_ok(), "{removed:?}");
        }
    }
    both_backends!(
        /// Folders of the system are never entered by a walk.
        folders_of_the_system_are_never_entered => never_entered
    );

    /// A folder above the target that cannot be examined refuses it (it
    /// fails closed), but for one that is not there, which is compared by
    /// its path alone; without folders to compare with, nothing is
    /// examined.
    #[test]
    fn folders_above_that_cannot_be_examined_refuse_the_target() {
        let (_guard, root) = tree(&["sys/"]);
        let protected = guarded(&[root.join("sys")], &[]);
        let failing =
            |_: &Path| -> io::Result<Identity> { Err(error(io::ErrorKind::PermissionDenied)) };
        let refused = protected.refuse(&root, &root.join("x"), Identity::UNKNOWN, failing);
        assert!(
            matches!(&refused, Err(JetsamError::Io { source, .. }) if source.to_string() == UNEXAMINED),
            "{refused:?}"
        );
        let none = Protected::default();
        assert!(
            none.refuse(&root, &root.join("x"), Identity::UNKNOWN, failing)
                .is_ok()
        );
        let missing = |_: &Path| -> io::Result<Identity> { Err(error(io::ErrorKind::NotFound)) };
        assert!(
            protected
                .refuse(&root, &root.join("x"), Identity::UNKNOWN, missing)
                .is_ok()
        );
        let by_path = Protected {
            folders: vec![Guarded {
                shown: root.clone(),
                key: key_of(root.as_os_str().as_encoded_bytes(), cfg!(windows)),
                identity: Identity::UNKNOWN,
            }],
            ..Protected::default()
        };
        let refused = by_path.refuse(&root, &root.join("x"), Identity::UNKNOWN, missing);
        assert!(
            matches!(&refused, Err(JetsamError::Io { source, .. }) if source.to_string() == folder_words(&root)),
            "{refused:?}"
        );
    }

    /// A folder that is not there is left out of the folders; one that
    /// cannot be examined is kept with its path alone, made canonical where
    /// it can be, as given where it cannot.
    #[test]
    fn folders_are_seen_as_they_are() {
        let (_guard, root) = tree(&["sys/"]);
        let sys = root.join("sys");
        let seen = Protected::seen(&[root.join("missing"), sys.clone()], &[], |path: &Path| {
            if path.ends_with("sys") {
                Err(error(io::ErrorKind::PermissionDenied))
            } else {
                Err(error(io::ErrorKind::NotFound))
            }
        });
        let canonical = fs::canonicalize(&sys).expect("canonical");
        assert_eq!(
            seen.folders,
            [Guarded {
                shown: sys,
                key: key_of(canonical.as_os_str().as_encoded_bytes(), cfg!(windows)),
                identity: Identity::UNKNOWN,
            }]
        );
        assert_eq!(seen.excepted, []);
        let gone = root.join("gone");
        let unseen = Protected::seen(std::slice::from_ref(&gone), &[], |_: &Path| {
            Ok(Identity::UNKNOWN)
        });
        assert_eq!(
            unseen.folders[0].key,
            key_of(gone.as_os_str().as_encoded_bytes(), cfg!(windows))
        );
    }

    /// The folders of macOS and of Linux, as the owner decided them and the
    /// second review settled them (`/pkg` added on macOS; the folders of
    /// people's files and volumes excepted on Linux).
    #[test]
    fn the_folders_of_macos_and_linux() {
        assert_eq!(
            MACOS,
            [
                "/System",
                "/Library",
                "/usr",
                "/bin",
                "/sbin",
                "/private",
                "/Applications",
                "/opt",
                "/pkg"
            ]
        );
        assert_eq!(
            MACOS_EXCEPTED,
            ["/private/tmp", "/private/var/tmp", "/private/var/folders"]
        );
        assert_eq!(
            LINUX,
            [
                "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/boot",
                "/opt", "/var", "/proc", "/sys", "/dev", "/run"
            ]
        );
        assert_eq!(
            LINUX_EXCEPTED,
            [
                "/run/media",
                "/run/user",
                "/var/home",
                "/var/mnt",
                "/var/tmp"
            ]
        );
    }

    /// The folders of Windows: the folder of Windows that the system
    /// reports, those of the variables, and the standard ones on the
    /// system's drive, each once whatever its spelling; the drive from the
    /// folder of Windows, else the variables, else `SystemDrive`, else `C:`.
    #[test]
    fn the_folders_of_windows() {
        assert_eq!(
            WINDOWS_VARIABLES,
            [
                "SystemRoot",
                "windir",
                "ProgramFiles",
                "ProgramFiles(x86)",
                "ProgramFiles(Arm)",
                "ProgramW6432",
                "ProgramData",
                "ALLUSERSPROFILE"
            ]
        );
        assert_eq!(
            WINDOWS_STANDARD,
            [
                "Windows",
                "Program Files",
                "Program Files (x86)",
                "Program Files (Arm)",
                "ProgramData"
            ]
        );
        let paths = |folders: Vec<PathBuf>| -> Vec<String> {
            folders
                .iter()
                .map(|folder| folder.to_string_lossy().into_owned())
                .collect()
        };
        let usual = |name: &str| -> Option<OsString> {
            match name {
                "SystemRoot" | "windir" => Some(OsString::from(r"C:\WINDOWS")),
                "ProgramFiles" | "ProgramW6432" => Some(OsString::from(r"C:\Program Files")),
                "ProgramFiles(x86)" => Some(OsString::from(r"C:\Program Files (x86)")),
                "ProgramFiles(Arm)" => Some(OsString::from(r"C:\Program Files (Arm)")),
                "ProgramData" | "ALLUSERSPROFILE" => Some(OsString::from(r"C:\ProgramData")),
                "SystemDrive" => Some(OsString::from("C:")),
                _ => None,
            }
        };
        assert_eq!(
            paths(windows_folders(Some(OsString::from(r"C:\Windows")), usual)),
            [
                r"C:\Windows",
                r"C:\Program Files",
                r"C:\Program Files (x86)",
                r"C:\Program Files (Arm)",
                r"C:\ProgramData"
            ]
        );
        // A system on another drive, reported verbatim, with nothing else
        // known: its folder, and the standard ones on its drive.
        assert_eq!(
            paths(windows_folders(
                Some(OsString::from(r"\\?\D:\Windows")),
                |_| None
            )),
            [
                r"\\?\D:\Windows",
                r"D:\Program Files",
                r"D:\Program Files (x86)",
                r"D:\Program Files (Arm)",
                r"D:\ProgramData"
            ]
        );
        // Programs elsewhere, and empty values, which name nothing.
        let moved = |name: &str| -> Option<OsString> {
            match name {
                "windir" => Some(OsString::from(r"E:\Windows")),
                "ProgramFiles" => Some(OsString::from(r"F:\Apps")),
                _ => Some(OsString::new()),
            }
        };
        assert_eq!(
            paths(windows_folders(None, moved)),
            [
                r"E:\Windows",
                r"F:\Apps",
                r"E:\Program Files",
                r"E:\Program Files (x86)",
                r"E:\Program Files (Arm)",
                r"E:\ProgramData"
            ]
        );
        // Nothing but SystemDrive; and no drive at all, which fails closed.
        let drive = |name: &str| (name == "SystemDrive").then(|| OsString::from("G:"));
        assert_eq!(paths(windows_folders(None, drive))[0], r"G:\Windows");
        assert_eq!(
            paths(windows_folders(Some(OsString::from("Windows")), |_| None)),
            [
                "Windows",
                r"C:\Windows",
                r"C:\Program Files",
                r"C:\Program Files (x86)",
                r"C:\Program Files (Arm)",
                r"C:\ProgramData"
            ]
        );
    }

    /// The drive of the standard folders of Windows, in the documented
    /// order: the folder of Windows, then `SystemRoot`, then `windir`, then
    /// `SystemDrive`; never a variable of the programs' folders, whatever is
    /// missing before it (the second review of 0.4.0).
    #[test]
    fn the_drive_of_the_folders_of_windows_is_the_systems() {
        let paths = |folders: Vec<PathBuf>| -> Vec<String> {
            folders
                .iter()
                .map(|folder| folder.to_string_lossy().into_owned())
                .collect()
        };
        let ordered = |names: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                names
                    .iter()
                    .find(|(given, _)| *given == name)
                    .map(|(_, value)| OsString::from(*value))
            }
        };
        let programs_first = ordered(&[
            ("ProgramFiles", r"F:\Apps"),
            ("ProgramData", r"F:\Data"),
            ("SystemDrive", "G:"),
        ]);
        assert_eq!(
            paths(windows_folders(None, programs_first))[2],
            r"G:\Windows"
        );
        let root_second = ordered(&[("SystemRoot", ""), ("windir", r"H:\WIN")]);
        assert_eq!(paths(windows_folders(None, root_second))[1], r"H:\Windows");
        let system_root = ordered(&[("SystemRoot", r"K:\WIN"), ("windir", r"H:\WIN")]);
        assert_eq!(
            paths(windows_folders(
                Some(OsString::from(r"J:\WIN")),
                system_root
            ))[3],
            r"J:\Windows"
        );
    }

    /// A root (of a share, a drive or a volume) is refused as any target is
    /// when it is a folder of the system by its identity (as
    /// `\\localhost\ADMIN$\` is the folder of Windows): staged with the test's
    /// own folder given as a root, against every backend, with a root of the
    /// system that is not it; a root that is no folder of the system is
    /// cleaned. A backend that reads no identity cannot tell the root from the
    /// system's, and refuses it as that (see the cleaning's tests of roots).
    fn roots<B: Backend + Copy>(backend: B) {
        use crate::remove_empty::clean::{SystemRoot, run_root_guarded};
        let (_guard, root) = tree(&["sys/", "sys/a.temp"]);
        let sys = root.join("sys");
        let protected = guarded(std::slice::from_ref(&sys), &[]);
        let elsewhere = [SystemRoot {
            key: Some(b"/".to_vec()),
            identity: Identity {
                device: Some(u64::MAX),
                inode: Some(1),
            },
        }];
        let known = backend
            .stat_path(&sys)
            .expect("its status")
            .identity()
            .known();
        for remove in [false, true] {
            let refused = run_root_guarded(
                &backend,
                &sys,
                mac(Options::new()),
                remove,
                &elsewhere,
                &protected,
            );
            if known {
                assert!(refused_for(&refused, &sys), "{refused:?}");
            } else {
                assert!(refused.is_err(), "{refused:?}");
            }
        }
        assert!(sys.join("a.temp").exists());
        if !known {
            return;
        }
        let cleaned = run_root_guarded(
            &backend,
            &sys,
            mac(Options::new()),
            true,
            &elsewhere,
            &Protected::default(),
        )
        .expect("cleaned");
        assert_eq!(cleaned.removed, [sys.join("a.temp")]);
    }
    both_backends!(
        /// Roots that are folders of the system are refused as any target.
        roots_that_are_folders_of_the_system_are_refused => roots
    );

    /// A target reached through a share of this computer (a server that is
    /// this computer, by any of its local names or its own name, in any
    /// case) or through an administrative share that Windows makes (a
    /// drive's, `ADMIN$`, `PRINT$` or `IPC$`, on any server) is refused, to
    /// be cleaned by its local path; any other share and any other path is
    /// not, a hidden share of another server (`home$`) included (the owner's
    /// decision of 3rd December 2026). Only where shares are refused
    /// (Windows).
    #[test]
    fn shares_of_this_computer_are_refused() {
        assert_eq!(
            LOCAL_SERVERS,
            [
                "localhost",
                "127.0.0.1",
                "::1",
                "[::1]",
                "0--1.ipv6-literal.net",
                "."
            ]
        );
        for (path, share) in [
            (r"\\localhost\ADMIN$\", r"\\localhost\ADMIN$"),
            (r"\\LOCALHOST\Users\me", r"\\LOCALHOST\Users"),
            (r"\\127.0.0.1\data", r"\\127.0.0.1\data"),
            (r"\\[::1]\data\x", r"\\[::1]\data"),
            (r"//./c$/Windows", r"\\.\c$"),
            (r"\\?\UNC\localhost\C$\Windows", r"\\localhost\C$"),
            (r"\\?\unc\Desk-1\Music", r"\\Desk-1\Music"),
            (r"\\server\C$\Windows", r"\\server\C$"),
            (r"\\server\d$", r"\\server\d$"),
            (r"\\server\Admin$\System32", r"\\server\Admin$"),
            (r"\\server\print$\x64", r"\\server\print$"),
            (r"\\server\IPC$", r"\\server\IPC$"),
            (r"\\?\UNC\server\z$\x", r"\\server\z$"),
            (r"\\desk-1\photos", r"\\desk-1\photos"),
            (r"\\localhost\home$\me", r"\\localhost\home$"),
        ] {
            assert_eq!(
                shared(path.as_bytes(), Some("DESK-1")).as_deref(),
                Some(share),
                "{path}"
            );
        }
        assert_eq!(ADMINISTRATIVE_SHARES, ["ADMIN$", "PRINT$", "IPC$"]);
        // Hidden shares that people make on another server are shares like
        // any other: only a drive's (one ASCII letter) and Windows's own
        // names are administrative.
        for path in [
            r"\\nas\home$\me",
            r"\\server\profiles$",
            r"\\server\cd$",
            r"\\server\$",
            r"\\server\1$",
            r"\\server\é$",
            r"\\server\admins$",
            r"\\server\c",
            r"\\?\UNC\nas\Home$\x",
            r"\\server\photos\x",
            r"\\server",
            r"\\server\",
            r"C:\Windows",
            r"\\?\C:\Windows",
            r"\??\C:\Windows",
            "/usr/local",
            "relative",
            r"\\desk-1\photos",
        ] {
            assert_eq!(shared(path.as_bytes(), Some("")), None, "{path}");
        }
        assert_eq!(shared(br"\\desk-1\photos", None), None);
        // Refused, by the path given or by the place found, only where
        // shares are refused.
        let shares = Protected {
            shares: Shares {
                refused: true,
                computer: Some("Desk-1".to_owned()),
                ..Shares::default()
            },
            ..Protected::default()
        };
        let given = Path::new(r"\\localhost\ADMIN$\");
        let refused = shares.refuse(given, Path::new("elsewhere"), Identity::UNKNOWN, examine);
        let words = shared_words(r"\\localhost\ADMIN$");
        assert!(
            matches!(&refused, Err(JetsamError::Io { path, source })
                if path == given && source.to_string() == words),
            "{refused:?}"
        );
        let found = Path::new(r"\\?\UNC\desk-1\Music\x");
        let refused = shares.refuse(Path::new("Z:"), found, Identity::UNKNOWN, examine);
        assert!(refused.is_err(), "{refused:?}");
        assert!(
            Protected::default()
                .refuse(given, found, Identity::UNKNOWN, examine)
                .is_ok()
        );
    }

    /// On the data volume of macOS, a target through a firmlinked folder is
    /// judged by the path it mirrors: `/System/Volumes/Data/Users/x` as
    /// `/Users/x`, so that both have one answer, while a folder of the data
    /// volume that the root does not show stays inside `/System`. Staged with
    /// the test's own folders, the firmlink by an examination that finds the
    /// same identity at both paths, on every platform.
    #[test]
    fn the_data_volume_is_judged_as_it_is_shown() {
        let (_guard, root) = tree(&[
            "sys/",
            "sys/data/",
            "sys/data/home/",
            "sys/data/home/x/",
            "sys/data/hidden/",
            "sys/data/hidden/y/",
            "top/",
        ]);
        let root = fs::canonicalize(&root).expect("canonical");
        let sys = root.join("sys");
        let volume = sys.join("data");
        let shown = root.join("top");
        let firmlinked = |path: &Path| -> io::Result<Identity> {
            if path == shown.join("home") {
                examine(&volume.join("home"))
            } else {
                examine(path)
            }
        };
        let mirror = Mirror {
            volume: volume.clone(),
            shown: shown.clone(),
        };
        assert_eq!(
            mirrored(&volume.join("home").join("x"), &mirror, firmlinked),
            Some(shown.join("home").join("x"))
        );
        assert_eq!(
            mirrored(&volume.join("home"), &mirror, firmlinked),
            Some(shown.join("home"))
        );
        // Not through a firmlink, not on the volume, or the volume itself.
        for unmirrored in [
            volume.join("hidden").join("y"),
            root.join("elsewhere"),
            volume.clone(),
        ] {
            assert_eq!(mirrored(&unmirrored, &mirror, firmlinked), None);
        }
        // One whose folder at the root cannot be examined is not mirrored.
        assert_eq!(
            mirrored(&volume.join("home").join("x"), &mirror, |path: &Path| {
                if path.starts_with(&shown) {
                    Err(error(io::ErrorKind::NotFound))
                } else {
                    examine(path)
                }
            }),
            None
        );
        let protected = Protected {
            mirror: Some(mirror),
            ..guarded(std::slice::from_ref(&sys), &[])
        };
        let place = volume.join("home").join("x");
        let identity = examine(&place).expect("examined");
        assert!(
            protected
                .refuse(&place, &place, identity, firmlinked)
                .is_ok()
        );
        let hidden = volume.join("hidden").join("y");
        let refused = protected.refuse(&hidden, &hidden, identity, firmlinked);
        assert!(
            matches!(&refused, Err(JetsamError::Io { source, .. }) if source.to_string() == folder_words(&sys)),
            "{refused:?}"
        );
    }

    /// The mount table of Linux is read with its escapes, and its device
    /// numbers encoded as `st_dev`; a line that cannot be read is left out.
    #[test]
    fn mount_tables_are_read() {
        let text = "\
22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
23 22 8:2 /usr/share /mnt/my\\040share rw - ext4 /dev/sda2 rw
24 22 259:65536 /@home /home rw - btrfs /dev/nvme0n1p3 rw
broken line
25 22 x:y / /x rw - tmpfs tmpfs rw
";
        let mounts = mounts_of(text);
        assert_eq!(
            mounts,
            [
                Mount {
                    device: 0x0802,
                    root: PathBuf::from("/"),
                    point: PathBuf::from("/"),
                    kind: "ext4".to_owned(),
                    source: "/dev/sda2".to_owned(),
                },
                Mount {
                    device: 0x0802,
                    root: PathBuf::from("/usr/share"),
                    point: PathBuf::from("/mnt/my share"),
                    kind: "ext4".to_owned(),
                    source: "/dev/sda2".to_owned(),
                },
                Mount {
                    device: (259 << 8) | ((65_536 & 0xffff_ff00) << 12),
                    root: PathBuf::from("/@home"),
                    point: PathBuf::from("/home"),
                    kind: "btrfs".to_owned(),
                    source: "/dev/nvme0n1p3".to_owned(),
                },
            ]
        );
        assert_eq!(mounts_of("1 1 8:1 /a\\134b\\9 /c - x y z").len(), 1);
        assert_eq!(
            mounts_of("1 1 8:1 /a\\134b\\9 /c - x y z")[0].root,
            PathBuf::from("/a\\b\\9")
        );
        // A share of the kernel's client, its source escaped; a line without
        // the separator, which names no kind and no source.
        let shares = mounts_of(
            "40 22 0:52 / /mnt/c\\040drive rw - cifs //nas/C$\\040x rw\n41 22 0:53 / /y rw",
        );
        assert_eq!(
            (
                shares[0].kind.as_str(),
                shares[0].source.as_str(),
                shares[0].point.as_path()
            ),
            ("cifs", "//nas/C$ x", Path::new("/mnt/c drive"))
        );
        assert_eq!(
            (shares[1].kind.as_str(), shares[1].source.as_str()),
            ("", "")
        );
    }

    /// The sources of mounted shares are read for their server and share
    /// alone, whatever user, domain, password or port they record, the
    /// percent escapes of macOS read back; anything that names no share is
    /// none.
    #[test]
    fn sources_of_mounted_shares_are_read() {
        let pair = |server: &str, share: &str| {
            Some((server.as_bytes().to_vec(), share.as_bytes().to_vec()))
        };
        for (source, expected) in [
            ("//nas/C$", pair("nas", "C$")),
            ("//nas/c$/Windows/System32", pair("nas", "c$")),
            (r"\\nas\share", pair("nas", "share")),
            ("//DOMAIN;bob:secret@nas/ADMIN$", pair("nas", "ADMIN$")),
            ("//bob@nas:445/share", pair("nas", "share")),
            ("//guest:@my%20nas/C%24", pair("my nas", "C$")),
            ("//[fe80::1]/c$", pair("[fe80::1]", "c$")),
            ("//[fe80::1]:445/c$", pair("[fe80::1]", "c$")),
            ("//fe80::1/c$", pair("fe80::1", "c$")),
            ("//[::1/x", pair("[::1", "x")),
            ("//nas/100%zz%4", pair("nas", "100%zz%4")),
            ("//nas", None),
            ("/dev/sda2", None),
            ("/x", None),
            ("", None),
        ] {
            assert_eq!(source_share(source.as_bytes()), expected, "{source}");
        }
    }

    /// The names of gvfs's folders, and the paths below kio-fuse's, are read
    /// for the share they show; any other is none.
    #[test]
    fn shares_that_fuse_clients_show_are_read() {
        let pair = |server: &str, share: &str| {
            Some((server.as_bytes().to_vec(), share.as_bytes().to_vec()))
        };
        for (name, expected) in [
            (
                "smb-share:server=nas,share=c%24,user=bob",
                pair("nas", "c$"),
            ),
            (
                "smb-share:domain=W,server=nas,share=photos",
                pair("nas", "photos"),
            ),
            (
                "smb-share:server=nas,odd,share=ADMIN$",
                pair("nas", "ADMIN$"),
            ),
            ("smb-share:server=nas", None),
            ("sftp:host=nas,user=bob", None),
            ("smb-server:server=nas", None),
        ] {
            assert_eq!(gvfs_share(name.as_bytes()), expected, "{name}");
        }
        for (below, expected) in [
            ("smb/bob@nas:445/C$/Windows", pair("nas", "C$")),
            ("smb/nas/photos", pair("nas", "photos")),
            ("sftp/nas/x", None),
            ("smb/nas", None),
            ("smb", None),
            ("", None),
        ] {
            assert_eq!(kio_share(Path::new(below)), expected, "{below}");
        }
    }

    /// A share is refused if it is one of this computer (by a name that
    /// stands for any computer, or by this computer's own name, its short
    /// name or a longer one) or an administrative share of any server; a
    /// hidden share of another server is not.
    #[test]
    fn mounted_shares_are_told_as_shares_by_their_path_are() {
        let shares = |computer: &str| Protected {
            mounts: vec![Mount {
                device: 7,
                point: PathBuf::from("/mnt/x"),
                kind: "cifs".to_owned(),
                ..Mount::default()
            }],
            shares: Shares {
                computer: Some(computer.to_owned()),
                ..Shares::default()
            },
            ..Protected::default()
        };
        let refused = |source: &str, computer: &str| {
            let mut protected = shares(computer);
            protected.mounts[0].source = source.to_owned();
            protected.entered(
                Path::new("/mnt/x/y"),
                Identity {
                    device: Some(7),
                    inode: Some(1),
                },
            )
        };
        for (source, computer) in [
            ("//nas/C$", "desk-1"),
            ("//nas/print$", "desk-1"),
            ("//nas/IPC$", "desk-1"),
            ("//127.0.0.1/photos", "desk-1"),
            ("//desk-1.local/photos", "DESK-1"),
            ("//Desk-1._smb._tcp.local/photos", "desk-1.local"),
            ("//desk-1/photos", "desk-1.example.org"),
        ] {
            assert!(
                refused(source, computer).is_some(),
                "{source} on {computer}"
            );
        }
        for (source, computer) in [
            ("//nas/home$", "desk-1"),
            ("//nas/photos", "desk-1"),
            ("//desk-2/photos", "desk-1"),
            ("//nas/photos", ""),
        ] {
            assert_eq!(refused(source, computer), None, "{source} on {computer}");
        }
        // A source that names no share fails closed.
        assert_eq!(refused("/dev/sda2", "desk-1").as_deref(), Some(UNTOLD));
        // Another kind of file system names no share, whatever its source.
        let mut local = shares("desk-1");
        local.mounts[0].source = "//nas/C$".to_owned();
        local.mounts[0].kind = "nfs".to_owned();
        assert_eq!(
            local.entered(
                Path::new("/mnt/x"),
                Identity {
                    device: Some(7),
                    inode: Some(1)
                }
            ),
            None
        );
    }

    /// Where the device of a folder is not known (a backend that reads none,
    /// as the path backend on Windows), the mount that holds its path, the
    /// longest, decides; a mount that does not hold it does not, whatever
    /// its device; where the device is known, a mount of another device
    /// does not, whatever its point.
    #[test]
    fn mounts_are_told_by_their_paths_where_no_device_is_known() {
        let mount = |device: u64, point: &str, source: &str| Mount {
            device,
            point: PathBuf::from(point),
            kind: "cifs".to_owned(),
            source: source.to_owned(),
            ..Mount::default()
        };
        let protected = Protected {
            mounts: vec![
                mount(7, "/mnt", "//nas/photos"),
                mount(8, "/mnt/x", "//nas/C$"),
                mount(9, "/elsewhere", "//nas/ADMIN$"),
            ],
            ..Protected::default()
        };
        let unknown = Identity {
            device: None,
            inode: None,
        };
        let words = mounted_words("//nas/C$", Path::new("/mnt/x"));
        assert_eq!(
            protected.entered(Path::new("/mnt/x/y"), unknown),
            Some(words)
        );
        assert_eq!(protected.entered(Path::new("/mnt/y"), unknown), None);
        assert_eq!(protected.entered(Path::new("/other"), unknown), None);
        let photos = Identity {
            device: Some(7),
            inode: Some(1),
        };
        assert_eq!(protected.entered(Path::new("/mnt/x/y"), photos), None);
    }

    /// A target that lies on a mounted share that a target may not be
    /// reached through, or below a folder that lies on one, is refused,
    /// naming the share and the mount, never the user or the password of
    /// the mount; the mount is told by the device of the target and of each
    /// folder above it that lies on another file system, through the mount
    /// table injected over the test's own folders.
    #[test]
    fn targets_on_mounted_shares_are_refused() {
        let (_guard, root) = tree(&["share/", "share/x/"]);
        let place = root.join("share").join("x");
        let identity = examine(&place).expect("examined");
        let mounted = |source: &str| Protected {
            mounts: vec![Mount {
                device: identity.device.unwrap_or(1),
                point: root.join("share"),
                kind: "smb3".to_owned(),
                source: source.to_owned(),
                ..Mount::default()
            }],
            ..Protected::default()
        };
        let refused =
            mounted("//DOMAIN;bob:secret@nas/C$").refuse(&place, &place, identity, examine);
        let words = mounted_words("//nas/C$", &root.join("share"));
        assert!(
            matches!(&refused, Err(JetsamError::Io { path, source })
                if path == &place && source.kind() == io::ErrorKind::InvalidInput && source.to_string() == words),
            "{refused:?}"
        );
        let shown = format!("{refused:?}");
        assert!(
            !shown.contains("secret") && !shown.contains("bob"),
            "{shown}"
        );
        assert!(
            mounted("//nas/home$")
                .refuse(&place, &place, identity, examine)
                .is_ok()
        );
        // A folder above the target on another file system: the share's,
        // the target on a file system of its own below it.
        let elsewhere = Identity {
            device: Some(u64::MAX),
            inode: Some(1),
        };
        let above = |path: &Path| {
            if path == root.join("share") {
                Ok(identity)
            } else {
                examine(path)
            }
        };
        let refused = mounted("//nas/C$").refuse(&place, &place, elsewhere, above);
        assert!(refused.is_err(), "{refused:?}");
        // Of a share that may be reached, every folder above is looked at.
        assert!(
            mounted("//nas/home$")
                .refuse(&place, &place, elsewhere, above)
                .is_ok()
        );
        // A folder above that cannot be examined is left to the folders of
        // the system, which here are none.
        let unexaminable = |_: &Path| Err(io::Error::from(io::ErrorKind::PermissionDenied));
        assert!(
            mounted("//nas/C$")
                .refuse(&place, &place, elsewhere, unexaminable)
                .is_ok()
        );
        // Where the file system is asked for (macOS), by its answer: the
        // share mounted where it says, which a walk never asks about.
        let answered = Protected {
            shares: Shares {
                statfs: Statfs::Given(vec![
                    Mount {
                        point: root.clone(),
                        kind: "apfs".to_owned(),
                        ..Mount::default()
                    },
                    Mount {
                        point: root.join("share"),
                        kind: "smbfs".to_owned(),
                        source: "//bob:secret@nas/C%24".to_owned(),
                        ..Mount::default()
                    },
                ]),
                ..Shares::default()
            },
            ..Protected::default()
        };
        let refused = answered.refuse(&place, &place, identity, examine);
        assert!(
            matches!(&refused, Err(JetsamError::Io { source, .. }) if source.to_string() == words),
            "{refused:?}"
        );
        assert_eq!(answered.entered(&place, identity), None);
        let mine = root.join("mine");
        assert!(answered.refuse(&mine, &mine, identity, examine).is_ok());
    }

    /// The check of mounted shares fails closed: where the system cannot
    /// describe the file system of the target (`statfs` fails, as on a
    /// share whose server has gone), or describes a share whose name cannot
    /// be read (on Linux, where the table cannot be read, or holds no mount
    /// for the device, `statfs` names the kind alone), the target is
    /// refused; another kind of file system is not; a folder of a FUSE file
    /// system is read from its path alone. Through the seams (the table, and
    /// the answers of `statfs`), on every platform.
    #[test]
    fn mounted_shares_fail_closed() {
        let (_guard, root) = tree(&["t/"]);
        let place = root.join("t");
        let identity = examine(&place).expect("examined");
        let answering = |mounts: Vec<Mount>, answers: Vec<Mount>| Protected {
            mounts,
            shares: Shares {
                statfs: Statfs::Given(answers),
                ..Shares::default()
            },
            ..Protected::default()
        };
        let words = |protected: &Protected, place: &Path| match protected
            .refuse(place, place, identity, examine)
        {
            Ok(()) => None,
            Err(JetsamError::Io { source, .. }) => Some(source.to_string()),
            Err(other) => panic!("{other:?}"),
        };
        let at_root = |kind: &str| Mount {
            point: root.clone(),
            kind: kind.to_owned(),
            ..Mount::default()
        };
        // statfs fails: refused; a walk never asks.
        let failing = answering(Vec::new(), Vec::new());
        assert_eq!(words(&failing, &place).as_deref(), Some(UNDESCRIBED));
        assert_eq!(failing.entered(&place, identity), None);
        // The table cannot be read: an SMB share is refused, untold; another
        // kind of file system is not.
        for kind in ["cifs", "smb3", "smbfs"] {
            let untold = answering(Vec::new(), vec![at_root(kind)]);
            assert_eq!(words(&untold, &place).as_deref(), Some(UNTOLD), "{kind}");
        }
        assert_eq!(
            words(&answering(Vec::new(), vec![at_root("ext4")]), &place),
            None
        );
        // The table holds no mount for the device: so too.
        let elsewhere = Mount {
            device: identity.device.unwrap_or(1).wrapping_add(1),
            point: PathBuf::from("/elsewhere"),
            kind: "ext4".to_owned(),
            ..Mount::default()
        };
        let silent = answering(vec![elsewhere], vec![at_root("smb3")]);
        assert_eq!(words(&silent, &place).as_deref(), Some(UNTOLD));
        // A source of the table that names no share is untold too.
        let nameless = Protected {
            mounts: vec![Mount {
                device: identity.device.unwrap_or(1),
                point: root.clone(),
                kind: "cifs".to_owned(),
                source: "none".to_owned(),
                ..Mount::default()
            }],
            ..Protected::default()
        };
        assert_eq!(words(&nameless, &place).as_deref(), Some(UNTOLD));
        // A FUSE file system without the table: by the path alone.
        let fuse = answering(Vec::new(), vec![at_root(FUSE)]);
        let gvfs = root.join("smb-share:server=nas,share=c%24");
        assert_eq!(
            words(&fuse, &gvfs.join("Windows")),
            Some(mounted_words("//nas/c$", &gvfs))
        );
        let kio = root
            .join("kio-fuse-AbC123")
            .join("smb")
            .join("nas")
            .join("C$");
        assert_eq!(
            words(&fuse, &kio.join("Windows")),
            Some(mounted_words("//nas/C$", &kio))
        );
        let photos = root
            .join("kio-fuse-AbC123")
            .join("smb")
            .join("nas")
            .join("photos");
        assert_eq!(words(&fuse, &photos), None);
        assert_eq!(words(&fuse, &place), None);
    }

    /// The root of an installation of Windows is told by its contents: a
    /// folder holding a folder named `Windows` (in any ASCII case) that
    /// holds a folder named `System32` (in any ASCII case); a folder that
    /// holds a `Windows` without one, or a `System32` that is a file, or a
    /// `Windows` that is a file, is not one.
    #[test]
    fn installations_of_windows_are_told_by_their_contents() {
        let (_guard, root) = tree(&[
            "mixed/wINDOWS/sYsTeM32/",
            "only/Windows/",
            "file/Windows/",
            "file/Windows/System32",
            "flat/",
            "flat/Windows",
            "plain/",
        ]);
        assert!(installation_root(&root.join("mixed")));
        for folder in ["only", "file", "flat", "plain", "missing"] {
            assert!(!installation_root(&root.join(folder)), "{folder}");
        }
        assert!(standard(b"program files (ARM)") && !standard(b"Users"));
    }

    /// A target that is the root of an installation, or lies inside one of
    /// its standard folders (in any ASCII case), is refused, naming the root
    /// or that folder; its users' folders are not, but an installation
    /// inside them is, as is one nested anywhere.
    #[test]
    fn installations_of_windows_are_refused_as_the_system_is() {
        let (_guard, root) = tree(&[
            "drive/Windows/System32/",
            "drive/Program Files (x86)/app/",
            "drive/programdata/x/",
            "drive/Users/Public/",
            "drive/Users/me/VMs/inner/WINDOWS/system32/",
            "drive/Users/me/VMs/inner/Users/",
        ]);
        let drive = root.join("drive");
        let inner = drive.join("Users").join("me").join("VMs").join("inner");
        assert_eq!(installed(&drive), Some(installation_words(&drive)));
        for (place, folder) in [
            (drive.join("Windows").join("Fonts"), drive.join("Windows")),
            (drive.join("Windows"), drive.join("Windows")),
            (
                drive.join("Program Files (x86)").join("app"),
                drive.join("Program Files (x86)"),
            ),
            (
                drive.join("programdata").join("x"),
                drive.join("programdata"),
            ),
            (inner.join("WINDOWS").join("x"), inner.join("WINDOWS")),
        ] {
            assert_eq!(installed(&place), Some(folder_words(&folder)), "{place:?}");
        }
        assert_eq!(installed(&inner), Some(installation_words(&inner)));
        for place in [
            drive.join("Users").join("Public"),
            drive.join("Users"),
            inner.join("Users"),
            root.clone(),
            PathBuf::from("relative"),
        ] {
            assert_eq!(installed(&place), None, "{place:?}");
        }
        // Through the refusal, only where installations are looked for.
        let looked = Protected {
            installations: true,
            ..Protected::default()
        };
        let identity = examine(&drive).expect("examined");
        let refused = looked.refuse(&drive, &drive, identity, examine);
        assert!(
            matches!(&refused, Err(JetsamError::Io { path, source })
                if path == &drive && source.kind() == io::ErrorKind::InvalidInput
                    && source.to_string() == installation_words(&drive)),
            "{refused:?}"
        );
        assert!(
            Protected::default()
                .refuse(&drive, &drive, identity, examine)
                .is_ok()
        );
    }

    /// A look at a folder named so that fails otherwise than by its absence
    /// counts where the look fails closed (below a `Windows` found) and does
    /// not otherwise; staged on every platform by a path that holds a NUL,
    /// which every system refuses as an invalid argument, before anything is
    /// asked of the file system.
    #[test]
    fn looks_that_fail_count_below_a_windows_alone() {
        let invalid = Path::new("in\0valid");
        let spellings = ["System32", "SYSTEM32", "system32"].map(|name| invalid.join(name));
        for spelling in &spellings {
            assert_eq!(
                fs::metadata(spelling).map_err(|cause| cause.kind()).err(),
                Some(io::ErrorKind::InvalidInput)
            );
        }
        assert_eq!(named_folders(invalid, "System32", true), spellings);
        assert_eq!(
            named_folders(invalid, "Windows", false),
            Vec::<PathBuf>::new()
        );
        assert!(!installation_root(invalid));
    }

    /// A folder that may be searched but not read is looked at by the usual
    /// spellings of the names; a `Windows` whose `System32` cannot be looked
    /// at counts (it fails closed); a folder that cannot be searched, below
    /// which nothing can be reached, is none.
    #[cfg(unix)]
    #[test]
    fn installations_of_windows_are_told_in_folders_that_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            return;
        }
        let (_guard, root) = tree(&[
            "searched/Windows/System32/",
            "odd/wInDoWs/System32/",
            "closed/Windows/System32/",
            "unsearched/Windows/System32/",
        ]);
        let mode = |path: &Path, mode: u32| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
        };
        mode(&root.join("searched"), 0o311);
        mode(&root.join("odd"), 0o311);
        mode(&root.join("closed").join("Windows"), 0o000);
        mode(&root.join("unsearched"), 0o000);
        let found = [
            installation_root(&root.join("searched")),
            // The usual spellings alone, where the folder cannot be read: on a
            // volume that folds case, any spelling is found.
            installation_root(&root.join("odd")),
            installation_root(&root.join("closed")),
            installation_root(&root.join("unsearched")),
        ];
        for folder in ["searched", "odd", "unsearched"] {
            mode(&root.join(folder), 0o755);
        }
        mode(&root.join("closed").join("Windows"), 0o755);
        let folds = root.join("ODD").exists();
        assert_eq!(found, [true, folds, true, false]);
    }

    /// A walk passes by (a cleaning), or stops at (a removal, before
    /// anything is removed), the root of an installation of Windows that it
    /// meets, told by its entries, naming it; a folder that holds a
    /// `Windows` without a `System32` is walked as any.
    fn installations_in_walks<B: Backend + Copy>(backend: B) {
        let (_guard, root) = tree(&[
            "drive/wInDoWs/System32/",
            "drive/wInDoWs/a.temp",
            "drive/Users/Public/",
            "drive/Users/Public/b.temp",
            "lookalike/Windows/",
            "lookalike/Windows/c.temp",
            "d.temp",
        ]);
        let root = read_back(&backend, &root);
        let looked = Protected {
            installations: true,
            ..Protected::default()
        };
        let cleaned = cleaning(&backend, &root, &looked, false).expect("cleaned");
        assert_eq!(
            cleaned.removed,
            [
                root.join("d.temp"),
                root.join("lookalike").join("Windows").join("c.temp")
            ]
        );
        let removed = removal(&backend, &root, &looked, true);
        let words = installation_words(&root.join("drive"));
        assert!(
            matches!(&removed, Err(JetsamError::Io { source, .. }) if source.to_string() == words),
            "{removed:?}"
        );
        assert!(root.join("d.temp").exists());
        let public = root.join("drive").join("Users").join("Public");
        let cleaned = cleaning(&backend, &public, &looked, true).expect("cleaned");
        assert_eq!(cleaned.removed, [public.join("b.temp")]);
    }
    both_backends!(
        /// Walks pass by, or stop at, the installations of Windows they meet.
        walks_never_enter_installations_of_windows => installations_in_walks
    );

    /// A walk tells the root of an installation of Windows from its listed
    /// entries, failing closed where a `Windows` cannot be opened or listed,
    /// or a `System32` in it cannot be looked at for another reason than its
    /// absence; a `Windows` or a `System32` that is no folder is none.
    #[test]
    fn walks_tell_installations_failing_closed() {
        let (_guard, root) = tree(&[
            "drive/",
            "drive/Windows/",
            "drive/Windows/System32/",
            "plain/",
            "plain/Windows/",
            "plain/Windows/System32",
        ]);
        let told = |folder: &str, hook: Hook| {
            let backend = Faulty::new(PortableBackend).on(hook);
            let dir = backend.open_dir(&root.join(folder)).expect("opened");
            let entries = backend.list(&dir).expect("listed");
            walk::holds_windows(&backend, &dir, &entries)
        };
        let failing = |op: Op, named: &'static str, kind: io::ErrorKind| {
            Box::new(move |at: Op, name: &OsStr| {
                (at == op && name == named).then(|| io::Error::from(kind))
            }) as Hook
        };
        assert!(told("drive", Box::new(|_, _| None)));
        assert!(!told("plain", Box::new(|_, _| None)));
        let denied = io::ErrorKind::PermissionDenied;
        assert!(told("drive", failing(Op::OpenDirAt, "Windows", denied)));
        let file = io::ErrorKind::NotADirectory;
        assert!(!told("drive", failing(Op::OpenDirAt, "Windows", file)));
        assert!(!told(
            "drive",
            failing(Op::StatAt, "System32", io::ErrorKind::NotFound)
        ));
        assert!(told("drive", failing(Op::StatAt, "System32", denied)));
        // The second listing is that of the folder named Windows.
        let mut listed = 0;
        let second = move |op: Op, _: &OsStr| {
            listed += u32::from(op == Op::List);
            (op == Op::List && listed == 2)
                .then(|| io::Error::from(io::ErrorKind::PermissionDenied))
        };
        assert!(told("drive", Box::new(second)));
    }

    /// The real system: no root of a Unix holds an installation of Windows;
    /// on Windows the drive of the folder of Windows is the root of one.
    #[test]
    fn the_real_installation_of_windows_is_told() {
        assert!(Protected::here().installations);
        if cfg!(windows) {
            let folder = std::env::var_os("SystemRoot").expect("Windows sets SystemRoot");
            let drive = Path::new(&folder).parent().expect("a drive").to_path_buf();
            assert!(installation_root(&drive), "{drive:?}");
        } else {
            assert!(!installation_root(Path::new("/")));
        }
    }

    /// Where the table is silent, the system is asked: of the system on
    /// macOS, and of the kernel on Linux, a folder of the test's own lies on
    /// no share, and one that is not there has no file system to describe,
    /// and both are judged by their paths alone; elsewhere the system has no
    /// answer, and the target is refused (it fails closed).
    #[test]
    fn the_system_is_asked_where_the_table_is_silent() {
        let (_guard, root) = tree(&["t/"]);
        let place = root.join("t");
        let identity = examine(&place).expect("examined");
        for (statfs, answers) in [
            (Statfs::System, cfg!(target_os = "macos")),
            (Statfs::Kernel, cfg!(target_os = "linux")),
        ] {
            let asked = Protected {
                shares: Shares {
                    statfs,
                    ..Shares::default()
                },
                ..Protected::default()
            };
            for target in [place.clone(), root.join("missing")] {
                let refused = asked.refuse(&target, &target, identity, examine);
                if answers {
                    assert!(refused.is_ok(), "{refused:?}");
                } else {
                    assert!(
                        matches!(&refused, Err(JetsamError::Io { source, .. }) if source.to_string() == UNDESCRIBED),
                        "{refused:?}"
                    );
                }
            }
        }
    }

    /// The shares that a FUSE file system shows are read from a path alone
    /// where no table says which client mounts it, and the magic numbers of
    /// Linux's `statfs` name the kinds that may show a share.
    #[test]
    fn shares_are_read_from_paths_and_magic_numbers() {
        let triple = |server: &str, share: &str, at: &str| {
            Some((
                server.as_bytes().to_vec(),
                share.as_bytes().to_vec(),
                PathBuf::from(at),
            ))
        };
        for (path, expected) in [
            (
                "/run/user/1000/gvfs/smb-share:server=nas,share=c%24/Windows",
                triple(
                    "nas",
                    "c$",
                    "/run/user/1000/gvfs/smb-share:server=nas,share=c%24",
                ),
            ),
            (
                "/run/user/1000/kio-fuse-AbC123/smb/bob@nas/C$/x",
                triple("nas", "C$", "/run/user/1000/kio-fuse-AbC123/smb/bob@nas/C$"),
            ),
            ("/home/me/smb/nas/C$", None),
            ("/x/kio-fuse-1/sftp/nas/y", None),
            ("/x/kio-fuse-1/smb/nas", None),
            ("/x/y", None),
        ] {
            assert_eq!(fuse_share(Path::new(path)), expected, "{path}");
        }
        assert_eq!(
            [0xFF53_4D42, 0xFE53_4D42, 0x517B, 0x6573_5546, 0xEF53].map(kind_of_magic),
            ["cifs", "smb3", "smbfs", FUSE, ""]
        );
    }

    /// The shares that a FUSE client shows as folders of one file system
    /// are told by the path below its folder: gvfs's by the name of the
    /// share's folder, kio-fuse's by `smb/<server>/<share>`; a target in
    /// one that may not be reached is refused, naming the share's folder.
    #[test]
    fn targets_on_shares_that_fuse_clients_show_are_refused() {
        let (_guard, root) = tree(&[
            "smb/",
            "smb/nas/",
            "smb/nas/C$/",
            "smb/nas/C$/x/",
            "smb/nas/photos/",
        ]);
        let device = examine(&root).expect("examined").device.unwrap_or(1);
        let shown_by = |kind: &str| Protected {
            mounts: vec![Mount {
                device,
                point: root.clone(),
                kind: kind.to_owned(),
                ..Mount::default()
            }],
            ..Protected::default()
        };
        let place = root.join("smb").join("nas").join("C$").join("x");
        let identity = examine(&place).expect("examined");
        let refused = shown_by(KIO_FUSE).refuse(&place, &place, identity, examine);
        let words = mounted_words("//nas/C$", &root.join("smb").join("nas").join("C$"));
        assert!(
            matches!(&refused, Err(JetsamError::Io { source, .. }) if source.to_string() == words),
            "{refused:?}"
        );
        let photos = root.join("smb").join("nas").join("photos");
        assert!(
            shown_by(KIO_FUSE)
                .refuse(&photos, &photos, identity, examine)
                .is_ok()
        );
        // gvfs: a folder named for the share (not made: Windows refuses a
        // colon in a name), and a path that names no share.
        let gvfs = shown_by(GVFS);
        let share = root.join("smb-share:server=nas,share=c%24");
        let words = mounted_words("//nas/c$", &share);
        assert_eq!(gvfs.entered(&share.join("Windows"), identity), Some(words));
        assert_eq!(gvfs.entered(&root.join("sftp:host=nas"), identity), None);
        assert_eq!(gvfs.entered(&root, identity), None);
        // A path outside the folder of the client, on its device.
        assert_eq!(gvfs.entered(Path::new("elsewhere"), identity), None);
    }

    /// A walk that meets a folder of such a share, as a FUSE client shows
    /// it, passes it by in a cleaning, and stops at it in a removal, before
    /// anything is removed; the folders of other shares are cleaned.
    fn shares_in_walks<B: Backend + Copy>(backend: B) {
        let (_guard, root) = tree(&[
            "smb/",
            "smb/nas/",
            "smb/nas/C$/",
            "smb/nas/C$/a.temp",
            "smb/nas/photos/",
            "smb/nas/photos/b.temp",
        ]);
        let root = read_back(&backend, &root);
        let protected = Protected {
            mounts: vec![Mount {
                device: examine(&root).expect("examined").device.unwrap_or(1),
                point: root.clone(),
                kind: KIO_FUSE.to_owned(),
                ..Mount::default()
            }],
            ..Protected::default()
        };
        let cleaned = cleaning(&backend, &root, &protected, true).expect("cleaned");
        let photos = root.join("smb").join("nas").join("photos");
        assert_eq!(cleaned.removed, [photos.join("b.temp")]);
        let share = root.join("smb").join("nas").join("C$");
        assert!(share.join("a.temp").exists());
        let removed = removal(&backend, &root, &protected, true);
        let words = mounted_words("//nas/C$", &share);
        assert!(
            matches!(&removed, Err(JetsamError::Io { source, .. }) if source.to_string() == words),
            "{removed:?}"
        );
        assert!(share.join("a.temp").exists());
    }
    both_backends!(
        /// Walks pass by, or stop at, the folders of shares that may not be
        /// reached.
        walks_never_enter_shares_that_may_not_be_reached => shares_in_walks
    );

    /// The words of a mounted share name it and its mount as the programs
    /// print a path.
    #[test]
    fn mounted_words_escape_what_they_name() {
        let words = mounted_words("//nas/C$\n", Path::new("/mnt/a\u{202e}b"));
        assert!(
            !words.contains('\n') && !words.contains('\u{202e}'),
            "{words}"
        );
        assert!(
            words.contains("(//nas/C$\\n), mounted at /mnt/a\\u{202e}b;"),
            "{words}"
        );
    }

    /// The real file systems of this platform, through what holds on any
    /// computer: on macOS `statfs` names `/` as mounted at `/`, and `/dev`
    /// as `devfs` at `/dev` (which checks the layout of its answer); on
    /// Linux the mount table holds `/` and `/proc`; elsewhere the system is
    /// not asked. The host name is read where there is one.
    #[test]
    fn the_real_file_systems_are_read() {
        let here = Protected::here();
        if cfg!(target_os = "macos") {
            let top = filesystem_of(Path::new("/")).expect("statfs of /");
            assert_eq!(top.point, Path::new("/"));
            assert!(!top.kind.is_empty() && !top.source.is_empty(), "{top:?}");
            let dev = filesystem_of(Path::new("/dev")).expect("statfs of /dev");
            assert_eq!(
                (dev.point.as_path(), dev.kind.as_str()),
                (Path::new("/dev"), "devfs")
            );
            assert_eq!(here.shares.statfs, Statfs::System);
        } else {
            assert_eq!(
                filesystem_of(Path::new("/")).map_err(|error| error.kind()),
                Err(io::ErrorKind::Unsupported)
            );
        }
        // On Linux the kernel names the kind of a file system by its magic
        // number: /proc's, PROC_SUPER_MAGIC, checks the reading of f_type.
        #[cfg(target_os = "linux")]
        assert_eq!(
            magic_of(Path::new("/proc")).expect("statfs of /proc"),
            0x9FA0
        );
        if cfg!(target_os = "linux") {
            assert_eq!(here.shares.statfs, Statfs::Kernel);
            assert_eq!(
                kind_of(Path::new("/proc")).expect("statfs of /proc").kind,
                ""
            );
        } else {
            assert_eq!(
                kind_of(Path::new("/")).map_err(|error| error.kind()),
                Err(io::ErrorKind::Unsupported)
            );
        }
        if !cfg!(any(target_os = "macos", target_os = "linux")) {
            assert_eq!(here.shares.statfs, Statfs::Not);
        }
        if cfg!(target_os = "linux") {
            assert!(
                here.mounts
                    .iter()
                    .any(|mount| mount.point == Path::new("/"))
            );
            assert!(
                here.mounts
                    .iter()
                    .any(|mount| mount.point == Path::new("/proc") && mount.kind == "proc")
            );
        }
        assert_eq!(here.shares.refused, cfg!(windows));
        // The computer's own name, on Unix its host name.
        if cfg!(unix) {
            assert!(here.shares.computer.is_some_and(|name| !name.is_empty()));
        }
    }

    /// A target that a bind mount of Linux shows at another path is judged
    /// at the path its folder has on a mount of the whole file system as
    /// well (the nearest that shows a folder above it), and where no such
    /// mount shows it, a target on the device of a folder of the system is
    /// refused (it fails closed). Staged with an injected mount table over
    /// the test's own folders, on every platform, the roots of the mounts
    /// within their file system written as the table writes them (from `/`),
    /// and the folders as the walk reads them back through `backend`: the
    /// table names paths, and on Windows the engine reads a folder back as
    /// `C:\…` where its canonical path is `\\?\C:\…`, so a table written
    /// with the one form would name no path of the other (the second review
    /// of 0.4.0: the test, written with the canonical form, failed there).
    fn bind_mounts<B: Backend + Copy>(backend: B) {
        let (_guard, root) = tree(&[
            "sys/",
            "sys/sub/",
            "sys/sub/x/",
            "alias/",
            "alias/x/",
            "own/",
        ]);
        let root = read_back(&backend, &root);
        let sys = root.join("sys");
        let device = examine(&root).expect("examined").device.unwrap_or(1);
        let top = root.ancestors().last().expect("a root").to_path_buf();
        // A folder as the root of a mount within its file system: from the
        // top, as `/proc/self/mountinfo` writes it (C:\ on Windows is `/`).
        let within =
            |path: &Path| Path::new("/").join(path.strip_prefix(&top).expect("below the top"));
        let whole = Mount {
            device,
            root: PathBuf::from("/"),
            point: top.clone(),
            ..Mount::default()
        };
        let alias = Mount {
            device,
            root: within(&sys.join("sub")),
            point: root.join("alias"),
            ..Mount::default()
        };
        let shown = |mounts: Vec<Mount>| Protected {
            mounts,
            ..guarded(std::slice::from_ref(&sys), &[])
        };
        let target = root.join("alias").join("x");
        // Through a mount of the whole file system: judged as sys/sub/x.
        let protected = shown(vec![whole.clone(), alias.clone()]);
        assert_eq!(
            protected.aliases(&target),
            Ok(vec![sys.join("sub").join("x")])
        );
        for remove in [false, true] {
            let cleaned = cleaning(&backend, &target, &protected, remove);
            assert!(refused_for(&cleaned, &sys), "{cleaned:?}");
        }
        // The mount point itself, and nothing but the whole file system.
        assert_eq!(
            protected.aliases(&root.join("alias")),
            Ok(vec![sys.join("sub")])
        );
        assert_eq!(protected.aliases(&root.join("own")), Ok(Vec::new()));
        // A nearer mount of the same file system that shows a folder above;
        // of two that show the same folder, the last of the table.
        let nearer = Mount {
            device,
            root: within(&sys),
            point: root.join("own"),
            ..Mount::default()
        };
        let farther = Mount {
            point: root.join("elsewhere"),
            ..nearer.clone()
        };
        let protected = shown(vec![whole.clone(), farther, nearer, alias.clone()]);
        assert_eq!(
            protected.aliases(&target),
            Ok(vec![root.join("own").join("sub").join("x")])
        );
        // No mount of the whole file system: on the device of a folder of
        // the system, refused; on another device, judged by its path.
        let protected = shown(vec![alias.clone()]);
        let refused = cleaning(&backend, &target, &protected, false);
        assert!(
            matches!(&refused, Err(JetsamError::Io { source, .. })
                if source.to_string() == unplaced_words(&sys)),
            "{refused:?}"
        );
        let elsewhere = Mount {
            device: device.wrapping_add(1),
            ..alias
        };
        let protected = shown(vec![elsewhere]);
        assert_eq!(protected.aliases(&target), Ok(Vec::new()));
        assert!(cleaning(&backend, &target, &protected, false).is_ok());
        // Without a mount table, nothing is shown elsewhere.
        assert_eq!(shown(Vec::new()).aliases(&target), Ok(Vec::new()));
    }
    /// The folder at `path` as the walk reads it back through `backend`: the
    /// path of its handle, where the backend reads one, else its canonical
    /// path (see `walk::located`).
    fn read_back<B: Backend>(backend: &B, path: &Path) -> PathBuf {
        let folder = backend.open_dir(path).expect("open the folder");
        backend
            .dir_path(&folder)
            .unwrap_or_else(|| fs::canonicalize(path).expect("canonical"))
    }
    both_backends!(
        /// Bind mounts are judged at the paths of the folders they show.
        bind_mounts_are_judged_where_their_folders_lie => bind_mounts
    );

    /// The words that name a folder escape it as the programs print a path,
    /// so that no name can break the line of the refusal.
    #[test]
    fn the_words_escape_the_folders_they_name() {
        let named = Path::new("C:\\Pro\ngram\u{202e}");
        for words in [
            folder_words(named),
            unplaced_words(named),
            shared_words("\\\\x\ny\\z"),
        ] {
            assert!(
                !words.contains('\n') && !words.contains('\u{202e}'),
                "{words}"
            );
        }
        assert!(folder_words(named).contains("C:\\Pro\\ngram\\u{202e}"));
    }

    /// The keys by which paths are compared: on Windows without the verbatim
    /// prefixes, with one separator, in lower case and with no separator at
    /// the end; elsewhere the bytes, with no `/` at the end but for the
    /// root.
    #[test]
    fn paths_are_compared_by_their_keys() {
        for (path, key) in [
            (r"\\?\C:\Windows\", r"c:\windows"),
            (r"\??\C:\Program Files", r"c:\program files"),
            (r"\\?\UNC\server\share\x", r"\\server\share\x"),
            ("C:/ProgramData/", r"c:\programdata"),
        ] {
            assert_eq!(key_of(path.as_bytes(), true), key.as_bytes(), "{path}");
        }
        for (path, key) in [
            ("/usr/", "/usr"),
            ("/", "/"),
            ("//", "/"),
            (r"/a\b", r"/a\b"),
        ] {
            assert_eq!(key_of(path.as_bytes(), false), key.as_bytes(), "{path}");
        }
    }

    /// The real folders of this platform, through checks alone: `/usr` and
    /// a folder inside it are refused by both checks, naming `/usr`; a
    /// folder in `/tmp` is not.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn the_real_folders_of_unix_are_refused() {
        let usr = Path::new("/usr");
        // On a system whose /bin is /usr/bin (the merged /usr of Debian,
        // Ubuntu and Fedora), /usr/bin is that folder by its identity, and
        // the refusal names /bin, the first listed folder that it is; /usr
        // itself is named only as /usr.
        let bin = Path::new("/bin");
        let options = Options::new();
        for target in [usr.to_path_buf(), usr.join("bin")] {
            let aliased = target.as_path() != usr;
            let cleaning = crate::check_clean(&target, &options);
            assert!(
                refused_for(&cleaning, usr) || (aliased && refused_for(&cleaning, bin)),
                "{target:?}: {cleaning:?}"
            );
            let removal = crate::check_removable(&target, &options);
            assert!(
                refused_for(&removal, usr) || (aliased && refused_for(&removal, bin)),
                "{target:?}: {removal:?}"
            );
        }
        let here = Protected::here();
        assert!(here.folders.iter().any(|folder| folder.shown == usr));
        let temporary = tempfile::tempdir_in("/tmp").expect("a folder in /tmp");
        assert!(crate::check_clean(temporary.path(), &options).is_ok());
    }

    /// The real folders of Windows, through checks alone: the folder of
    /// Windows and a folder inside it are refused by both checks.
    #[cfg(windows)]
    #[test]
    fn the_real_folders_of_windows_are_refused() {
        let here = Protected::here();
        let windows = PathBuf::from(
            crate::remove_empty::windows::windows_folder().expect("the folder of Windows"),
        );
        assert!(here.folders.iter().any(|folder| folder.shown == windows));
        let options = Options::new();
        for target in [windows.clone(), windows.join("System32")] {
            assert!(
                refused_for(&crate::check_clean(&target, &options), &windows),
                "{target:?}"
            );
            assert!(
                refused_for(&crate::check_removable(&target, &options), &windows),
                "{target:?}"
            );
        }
    }
}
