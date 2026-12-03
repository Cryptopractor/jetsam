/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * Integration tests of clean_dir and check_clean through the public
 * interface: what is removed and kept, the options, the refusals of the
 * target, and the failures a cleaning carries on past.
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

//! Integration tests of [`jetsam::clean_dir`] and [`jetsam::check_clean`].

use std::fs;
use std::path::{Path, PathBuf};

use jetsam::{CleanOutcome, JetsamError, NonJunkReason, Options, check_clean, clean_dir};
use tempfile::TempDir;

/// Whether this is macOS, where `.DS_Store` and `._NAME` are protected.
const MAC: bool = cfg!(target_os = "macos");

/// A temporary directory holding a directory `t` built from `spec`: a name
/// ending in `/` is a folder, anything else an empty file.
fn tree(spec: &[&str]) -> (TempDir, PathBuf) {
    let guard = tempfile::tempdir().expect("a temporary directory");
    let root = guard.path().join("t");
    fs::create_dir(&root).expect("create t");
    for item in spec {
        match item.strip_suffix('/') {
            Some(folder) => fs::create_dir_all(root.join(folder)).expect("create a folder"),
            None => fs::write(root.join(item), b"").expect("create a file"),
        }
    }
    (guard, root)
}

/// The paths of `names` (with "/" between components) under `root`, joined
/// with the platform's separator, as the cleaning names them.
fn under(root: &Path, names: &[&str]) -> Vec<PathBuf> {
    names
        .iter()
        .map(|name| {
            name.split('/')
                .fold(root.to_path_buf(), |path, part| path.join(part))
        })
        .collect()
}

/// Without `recursive` the target's own junk files go; with it, those of
/// the whole tree, every file of a junk folder included; no folder ever
/// goes, and the check reports exactly what the cleaning then removes.
#[test]
fn junk_files_go_and_folders_stay() {
    let (_guard, root) = tree(&[
        "a.temp",
        "keep.txt",
        "sub/",
        "sub/b.temp",
        "__pycache__/",
        "__pycache__/x.pyc",
        "__pycache__/deep/",
        "__pycache__/deep/notes.md",
        "empty/",
    ]);
    let flat = Options::new();
    let checked = check_clean(&root, &flat).expect("checked");
    assert_eq!(checked.removed, under(&root, &["a.temp"]));
    assert!(root.join("a.temp").exists(), "a check removes nothing");
    assert_eq!(clean_dir(&root, &flat).expect("cleaned"), checked);
    let deep = Options::new().recursive(true);
    let expected = under(
        &root,
        &[
            "__pycache__/deep/notes.md",
            "__pycache__/x.pyc",
            "sub/b.temp",
        ],
    );
    assert_eq!(
        check_clean(&root, &deep).expect("checked").removed,
        expected
    );
    let cleaned = clean_dir(&root, &deep).expect("cleaned");
    assert_eq!(cleaned.removed, expected);
    assert_eq!(cleaned.files_removed(), 3);
    assert_eq!(cleaned.to_string(), "3 files");
    for folder in ["sub", "__pycache__", "__pycache__/deep", "empty"] {
        assert!(root.join(folder).is_dir(), "{folder} stays");
    }
    assert!(root.join("keep.txt").exists());
    // Clean already: nothing to remove.
    let again = clean_dir(&root, &deep).expect("cleaned");
    assert_eq!(again, CleanOutcome::default());
    assert_eq!(again.to_string(), "0 files");
    assert!(root.is_dir(), "the target stays, empty or not");
}

/// The unsafe option removes overridable files alone, and never enters an
/// unsafe folder; a `.tmp` just made is young, and stays either way.
///
/// The cleaning reads the machine's own list of reboot operations (this is
/// the crate as its users build it): where Windows cannot read it, the
/// option is suspended, which the cleaning says (`unsafe_suspended`, from
/// the same reading), and nothing that the option alone lets go is removed.
/// The outcome of whichever state the cleaning says it met is asserted
/// exactly; only Windows keeps the list, so elsewhere the option is never
/// suspended.
#[test]
fn the_unsafe_option_and_the_age_of_tmp_files() {
    let (_guard, root) = tree(&[
        "report.bak",
        ".#report.bak",
        "fresh.tmp",
        ".Trashes/",
        ".Trashes/old.bak",
    ]);
    let deep = Options::new().recursive(true);
    let plain = clean_dir(&root, &deep).expect("cleaned");
    assert_eq!(plain.files_removed(), 0);
    assert!(!plain.unsafe_suspended, "never without the option");
    let cleaned = clean_dir(&root, &deep.allow_unsafe(true)).expect("cleaned");
    assert!(
        cfg!(windows) || !cleaned.unsafe_suspended,
        "only Windows keeps the list"
    );
    let removed: &[&str] = if cleaned.unsafe_suspended {
        &[]
    } else {
        &["report.bak"]
    };
    assert_eq!(cleaned.removed, under(&root, removed));
    for kept in [".#report.bak", "fresh.tmp", ".Trashes/old.bak"] {
        assert!(root.join(kept).exists(), "{kept} stays");
    }
    assert_eq!(root.join("report.bak").exists(), cleaned.unsafe_suspended);
}

/// On macOS a `.DS_Store` and a `._NAME` beside a file that stays are
/// kept; everywhere else the `.DS_Store` goes, and an empty `._NAME`
/// stays, as it cannot be read with certainty as holding no resource fork.
#[test]
fn the_metadata_of_macos_follows_the_platform() {
    let (_guard, root) = tree(&[".DS_Store", "._photo.jpg", "photo.jpg"]);
    let cleaned = clean_dir(&root, &Options::new()).expect("cleaned");
    let expected: &[&str] = if MAC { &[] } else { &[".DS_Store"] };
    assert_eq!(cleaned.removed, under(&root, expected));
    assert!(root.join("._photo.jpg").exists());
    // Once the file goes, both go on every platform.
    fs::remove_file(root.join("photo.jpg")).expect("remove the file");
    let cleaned = clean_dir(&root, &Options::new()).expect("cleaned");
    assert_eq!(cleaned.files_removed(), if MAC { 2 } else { 1 });
    assert!(!root.join("._photo.jpg").exists() && !root.join(".DS_Store").exists());
}

/// The target is refused as `remove_empty_dir` refuses it, and nothing is
/// removed: an unsafe folder, one inside it, a path that does not exist or
/// is not a directory.
#[test]
fn targets_are_refused() {
    let (_guard, root) = tree(&[".Trashes/", ".Trashes/501/", ".Trashes/a.temp", "b.temp"]);
    let deep = Options::new().recursive(true);
    assert!(matches!(
        clean_dir(root.join(".Trashes"), &deep),
        Err(JetsamError::ContainsNonJunk {
            reason: NonJunkReason::Unsafe(_),
            ..
        })
    ));
    assert!(matches!(
        check_clean(root.join(".Trashes/501"), &deep),
        Err(JetsamError::ContainsNonJunk {
            reason: NonJunkReason::InsideUnsafe(_),
            ..
        })
    ));
    assert!(matches!(
        clean_dir(root.join("missing"), &deep),
        Err(JetsamError::NotFound(_))
    ));
    assert!(matches!(
        clean_dir(root.join("b.temp"), &deep),
        Err(JetsamError::NotADirectory { .. })
    ));
    assert!(root.join(".Trashes/a.temp").exists() && root.join("b.temp").exists());
}

/// A cleaning carries on past a folder it cannot write in, removes
/// everything else, and fails at the end with every failure; the check
/// foresees it.
#[cfg(unix)]
#[test]
fn failures_are_carried_past_and_listed() {
    use std::os::unix::fs::PermissionsExt;
    let (_guard, root) = tree(&["a.temp", "locked/", "locked/b.temp", "z.temp"]);
    let locked = root.join("locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).expect("chmod 555");
    // The superuser writes in any folder: the failure cannot be staged.
    let restricted = fs::write(locked.join("probe"), b"").is_err();
    let _ = fs::remove_file(locked.join("probe"));
    let deep = Options::new().recursive(true);
    let checked = check_clean(&root, &deep);
    let cleaned = clean_dir(&root, &deep);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    if !restricted {
        return;
    }
    for result in [checked, cleaned] {
        match result {
            Err(JetsamError::IncompleteClean {
                cleaned, failures, ..
            }) => {
                assert_eq!(cleaned.removed, under(&root, &["a.temp", "z.temp"]));
                assert_eq!(failures.len(), 1);
                assert!(
                    matches!(&failures[0], JetsamError::Io { path, .. } if path == &locked.join("b.temp")),
                    "{failures:?}"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(locked.join("b.temp").exists() && !root.join("z.temp").exists());
}
