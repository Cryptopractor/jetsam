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

use super::RemoveOutcome;
use super::backend::{Backend, Meta};
#[cfg(unix)]
use super::fd::FdBackend;
use super::portable::PortableBackend;
use super::walk::{MAX_RELISTS, run};
#[cfg(windows)]
use super::windows::WindowsBackend;
use crate::error::{JetsamError, NonJunkReason};
use crate::is_junk::FileKind;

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
    /// [`Backend::list`].
    List,
    /// [`Backend::unlink_at`].
    Unlink,
    /// [`Backend::rmdir_at`].
    Rmdir,
    /// [`Backend::check_writable`].
    Writable,
    /// [`Backend::check_deletable`].
    Deletable,
}

/// Called before each operation with the operation and the name it
/// concerns (empty when it concerns no name); returns an error to inject.
type Hook = Box<dyn FnMut(Op, &OsStr) -> Option<io::Error>>;

/// Called with the metadata an operation returns; returns the metadata to
/// pass on.
type MetaHook = Box<dyn FnMut(Op, &OsStr, Meta) -> Meta>;

/// A backend that wraps another and lets a test interfere.
struct Faulty<B> {
    /// The real backend.
    inner: B,
    /// The hook called before each operation.
    hook: RefCell<Hook>,
    /// The hook that may alter returned metadata.
    meta_hook: RefCell<MetaHook>,
}

impl<B> Faulty<B> {
    /// Wraps `inner` with hooks that change nothing.
    fn new(inner: B) -> Self {
        Self {
            inner,
            hook: RefCell::new(Box::new(|_, _| None)),
            meta_hook: RefCell::new(Box::new(|_, _, meta| meta)),
        }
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

    fn list(&self, dir: &B::Dir) -> io::Result<Vec<OsString>> {
        self.before(Op::List, OsStr::new(""))?;
        self.inner.list(dir)
    }

    fn unlink_at(&self, dir: &B::Dir, name: &OsStr) -> io::Result<()> {
        self.before(Op::Unlink, name)?;
        self.inner.unlink_at(dir, name)
    }

    fn rmdir_at(&self, dir: &B::Dir, name: &OsStr) -> io::Result<()> {
        self.before(Op::Rmdir, name)?;
        self.inner.rmdir_at(dir, name)
    }

    fn check_writable(&self, dir: &B::Dir) -> io::Result<()> {
        self.before(Op::Writable, OsStr::new(""))?;
        self.inner.check_writable(dir)
    }

    fn check_deletable(&self, dir: &B::Dir, name: &OsStr) -> io::Result<()> {
        self.before(Op::Deletable, name)?;
        self.inner.check_deletable(dir, name)
    }

    fn effective_uid(&self) -> Option<u32> {
        self.inner.effective_uid()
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
/// of Unix (`FdBackend`) or of Windows (`WindowsBackend`).
macro_rules! both_backends {
    ($(#[$attribute:meta])* $test:ident => $scenario:ident) => {
        $(#[$attribute])*
        #[test]
        fn $test() {
            $scenario(PortableBackend);
            #[cfg(unix)]
            $scenario(FdBackend);
            #[cfg(windows)]
            $scenario(WindowsBackend);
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
    let result = crate::remove_empty_dir(&folded, false);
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

    /// A subdirectory this process may not modify: the Unix backend refuses
    /// before removing anything; the portable backend predicts it only on
    /// macOS (by asking whether each entry may be deleted), and elsewhere
    /// stops part-way, reporting what it removed.
    #[test]
    fn unwritable_subdirectories() {
        if FdBackend.effective_uid() == Some(0) {
            return; // The superuser ignores permissions.
        }
        let (_guard, root) = tree(&["a.temp", "sub/", "sub/b.temp"]);
        let sub = root.join("sub");
        // sub becomes read-only: its entries cannot be removed. The descriptor
        // backend asks the kernel beforehand (access) and refuses up front; the
        // portable backend asks only on macOS (_DELETE_OK of each entry), and
        // elsewhere finds out part-way.
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o555)).expect("chmod 555");
        let fd = run(&FdBackend, &root, true, true);
        let portable = run(&PortableBackend, &root, true, true);
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        assert!(
            matches!(&fd, Err(JetsamError::Io { path, source }) if path == &sub && source.kind() == io::ErrorKind::PermissionDenied),
            "{fd:?}"
        );
        if cfg!(target_vendor = "apple") {
            assert!(
                matches!(&portable, Err(JetsamError::Io { path, source }) if path == &sub.join("b.temp") && source.kind() == io::ErrorKind::PermissionDenied),
                "{portable:?}"
            );
            assert!(root.join("a.temp").exists(), "nothing removed");
        } else {
            assert!(
                matches!(portable, Err(JetsamError::Incomplete { .. })),
                "{portable:?}"
            );
        }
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
    //! attributes, access control lists and names, and the attack of
    //! finding C2 of the hostile review of 30th November 2026, staged against
    //! the handle-based backend.
    //!
    //! Junctions need no privilege (`mklink /J`), so every test that uses
    //! one runs everywhere and fails loudly if one cannot be made. Symbolic
    //! links need developer mode or administrator rights; the tests that use
    //! them say so and stop cleanly where they cannot be made.

    use std::os::windows::ffi::OsStringExt;
    use std::process::Command;

    use super::*;

    /// Creates a junction at `link` to the directory `target`, and checks
    /// that the standard library sees it as the walk must (a symbolic link).
    /// Panics if it cannot: every caller depends on it.
    fn junction(link: &Path, target: &Path) {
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
    /// Returns false, and says so, where this process may not create one
    /// (without developer mode or administrator rights).
    fn symbolic_link(link: &Path, target: &Path, directory: bool) -> bool {
        let made = if directory {
            std::os::windows::fs::symlink_dir(target, link)
        } else {
            std::os::windows::fs::symlink_file(target, link)
        };
        match made {
            Ok(()) => true,
            Err(error) => {
                eprintln!("skipped: symbolic links cannot be created here ({error})");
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

    /// A hook that, just before the `nth` call (counting from 1) of `op` on
    /// `name`, swaps the junk folder `t/@eaDir` for a junction to `victim`,
    /// as an attacker who may write to the tree can: the folder is renamed
    /// out of the tree, and a junction takes its name. The hook then checks
    /// that the path the tree had now leads outside it, so that the attack is
    /// known to be staged, not merely attempted.
    fn swap_at(
        op: Op,
        name: &'static str,
        nth: usize,
        root: &Path,
        victim: &Path,
    ) -> impl FnMut(Op, &OsStr) -> Option<io::Error> + 'static {
        let junk = root.join("@eaDir");
        let away = root.parent().expect("a parent").join("away");
        let victim = victim.to_path_buf();
        let mut seen = 0;
        move |current, current_name| {
            if current == op && current_name == name {
                seen += 1;
                if seen == nth {
                    fs::rename(&junk, &away).expect("move the junk folder out of the tree");
                    junction(&junk, &victim);
                    assert_eq!(
                        fs::read_to_string(junk.join("thesis.docx")).expect("through the junction"),
                        "victim thesis"
                    );
                }
            }
            None
        }
    }

    /// The moments at which the attack is staged: the operation, the name it
    /// concerns, and which call of it (phase 1 makes the first call of each,
    /// phase 2 the second).
    const MOMENTS: [(Op, &str, usize); 8] = [
        // Between the phases: phase 2 reopens the target.
        (Op::OpenDirAt, "t", 2),
        // Phase 2, before the junk folder is examined again...
        (Op::StatAt, "@eaDir", 2),
        // ...between its examination and its opening...
        (Op::OpenDirAt, "@eaDir", 2),
        // ...and between its opening and its listing. Phase 1 lists t,
        // @eaDir and bait; phase 2 lists t, lists it again before its first
        // describer (@eaDir is one), then lists @eaDir: the sixth listing.
        (Op::List, "", 6),
        // Inside it, after it was opened and listed: before the first file is
        // deleted...
        (Op::Unlink, "a.jpg", 1),
        // ...before a subfolder of the listing is examined...
        (Op::StatAt, "bait", 2),
        // ...before a file of the listing is examined...
        (Op::StatAt, "thesis.docx", 2),
        // ...and once it has been emptied, before it is removed.
        (Op::Rmdir, "@eaDir", 1),
    ];

    /// Finding C2: a junk folder swapped for a junction to a folder outside
    /// the tree, between the phases or between any two operations of phase
    /// 2, never sends the removal outside the tree. Every handle opened before
    /// the swap still names the original folder, every open after it opens
    /// the junction itself and refuses it, and so the files outside survive,
    /// unchanged, at every moment; the junction is not removed either, and
    /// the removal fails.
    #[test]
    fn junctions_swapped_in_never_redirect_the_removal() {
        for (op, name, nth) in MOMENTS {
            let (_guard, root, victim) = attack_tree();
            let attacked = Faulty::new(WindowsBackend).on(swap_at(op, name, nth, &root, &victim));
            let result = run(&attacked, &root, false, true);
            assert!(
                victim_intact(&victim),
                "{op:?} {name:?} #{nth}: files outside the tree were deleted ({result:?})"
            );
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
    /// way, against the path-based backend, does reach the folder outside
    /// the tree and deletes its files. So the test above proves the
    /// handle-based backend, not a staging that fails to stage anything.
    #[test]
    fn the_attack_reaches_outside_through_paths() {
        let (_guard, root, victim) = attack_tree();
        let attacked =
            Faulty::new(PortableBackend).on(swap_at(Op::Unlink, "a.jpg", 1, &root, &victim));
        let _ = run(&attacked, &root, false, true);
        assert!(
            !victim.join("thesis.docx").exists(),
            "the staging did not reach outside the tree"
        );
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
            assert!(backend.unlink_at(&dir, link).is_err(), "{name} unlinked");
            assert!(backend.rmdir_at(&dir, link).is_err(), "{name} removed");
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
        let unlink = WindowsBackend.unlink_at(&dir, OsStr::new("b.temp"));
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
        let refused = WindowsBackend.rmdir_at(&dir, OsStr::new("locked"));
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
            .unlink_at(&dir, OsStr::new("b.temp."))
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

    /// The removal of a directory that is not empty is refused, with the
    /// error the walk relists on; an empty one goes even while a handle to
    /// it is open (as the walk holds one to every directory it removes); and
    /// each operation reports the kinds and absences it meets as the walk
    /// expects.
    #[test]
    fn handle_operations_report_what_they_meet() {
        let (_guard, root) = tree(&["full/", "full/x.temp", "empty/", "file.temp"]);
        let backend = WindowsBackend;
        let dir = backend.open_dir(&root).expect("open the tree");
        let name = OsStr::new;
        let refused = backend.rmdir_at(&dir, name("full")).expect_err("not empty");
        assert_eq!(refused.kind(), io::ErrorKind::DirectoryNotEmpty);
        assert!(root.join("full").join("x.temp").exists());
        let held = backend
            .open_dir_at(&dir, name("empty"))
            .expect("open empty");
        backend.rmdir_at(&dir, name("empty")).expect("remove empty");
        drop(held);
        assert!(!root.join("empty").exists());
        let kind = |result: io::Result<()>| result.expect_err("refused").kind();
        assert_eq!(
            kind(backend.rmdir_at(&dir, name("file.temp"))),
            io::ErrorKind::NotADirectory
        );
        assert_eq!(
            kind(backend.unlink_at(&dir, name("full"))),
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
                kind(backend.unlink_at(&dir, missing)),
                io::ErrorKind::NotFound
            );
            assert_eq!(
                kind(backend.rmdir_at(&dir, missing)),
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
        backend.unlink_at(&dir, name("file.temp")).expect("unlink");
        assert!(!root.join("file.temp").exists());
    }

    /// A name that begins with a device name of DOS (`aux.temp`), which
    /// cap-std examines and lists but will not open, is refused in the check,
    /// before anything is removed, rather than taken for an entry that has
    /// vanished.
    #[test]
    fn device_names_are_refused_before_anything_is_removed() {
        let (_guard, root) = tree(&["a.temp"]);
        // A verbatim path (\\?\) creates the name as it is, not the device.
        let verbatim = fs::canonicalize(&root).expect("a verbatim path");
        fs::write(verbatim.join("aux.temp"), b"").expect("a name like a device");
        let dir = WindowsBackend.open_dir(&root).expect("open the tree");
        let examined = WindowsBackend
            .stat_at(&dir, OsStr::new("aux.temp"))
            .expect("examined");
        assert_eq!(examined.kind, FileKind::RegularFile);
        let predicted = WindowsBackend.check_deletable(&dir, OsStr::new("aux.temp"));
        drop(dir);
        assert_eq!(
            predicted.expect_err("refused").kind(),
            io::ErrorKind::PermissionDenied
        );
        let result = run(&WindowsBackend, &root, false, true);
        assert!(
            matches!(&result, Err(JetsamError::Io { path, source })
                if path == &root.join("aux.temp") && source.kind() == io::ErrorKind::PermissionDenied),
            "{result:?}"
        );
        assert!(verbatim.join("a.temp").exists(), "nothing removed");
        assert!(verbatim.join("aux.temp").exists(), "nothing removed");
    }

    /// cap-fs-ext's own `open_dir_nofollow` refuses a junction, as it refuses
    /// a symbolic link; and so does this backend's `open_dir_at`. This backend
    /// does not use the former, because cap-std opens every directory without
    /// sharing its deletion: a directory held open that way cannot be
    /// deleted, and the walk holds each directory open while it removes it.
    #[test]
    fn cap_std_directory_handles_and_junctions() {
        use cap_fs_ext::DirExt as _;
        let (guard, root) = tree(&["sub/"]);
        let outside = guard.path().join("outside");
        fs::create_dir(&outside).expect("create the outside folder");
        junction(&root.join("link"), &outside);
        let backend = WindowsBackend;
        let dir = backend.open_dir(&root).expect("open the tree");
        assert!(
            dir.open_dir_nofollow("link").is_err(),
            "cap-fs-ext entered it"
        );
        assert!(backend.open_dir_at(&dir, OsStr::new("link")).is_err());
        let held = dir
            .open_dir_nofollow("sub")
            .expect("open sub as cap-std does");
        assert!(
            backend.rmdir_at(&dir, OsStr::new("sub")).is_err(),
            "a cap-std directory handle does not block the deletion of its directory"
        );
        assert!(root.join("sub").is_dir());
        drop(held);
        let ours = backend
            .open_dir_at(&dir, OsStr::new("sub"))
            .expect("open sub as this backend does");
        backend
            .rmdir_at(&dir, OsStr::new("sub"))
            .expect("removed while this backend's handle is open");
        drop(ours);
        assert!(!root.join("sub").exists());
    }
}
