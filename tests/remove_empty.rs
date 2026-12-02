/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * Integration tests of remove_empty_dir and check_removable through the
 * public interface: the cases of the brief and the guarantees documented.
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

//! Integration tests of [`jetsam::remove_empty_dir`] and
//! [`jetsam::check_removable`].

use std::fs;
use std::path::{Path, PathBuf};

use jetsam::{
    FileKind, JetsamError, NonJunkReason, Options, RemoveOutcome, check_removable, remove_empty_dir,
};
use tempfile::TempDir;

/// A temporary directory holding an empty directory `t`, which the tests
/// fill and remove.
fn fresh() -> (TempDir, PathBuf) {
    let guard = tempfile::tempdir().expect("a temporary directory");
    let root = guard.path().join("t");
    fs::create_dir(&root).expect("create t");
    (guard, root)
}

/// Creates the empty files `names` under `dir`.
fn files(dir: &Path, names: &[&str]) {
    for name in names {
        fs::write(dir.join(name), b"").expect("create a file");
    }
}

/// Brief: an empty directory is removed and is gone.
#[test]
fn empty_directory_is_removed() {
    let (_guard, root) = fresh();
    // One directory (the target itself) and no files.
    let outcome = remove_empty_dir(&root, &Options::new()).expect("removed");
    assert_eq!(
        outcome,
        RemoveOutcome {
            directories_removed: 1,
            files_removed: 0
        }
    );
    assert!(!root.exists());
}

/// Brief: a directory holding only `.temp` files is removed.
#[test]
fn temp_files_only_is_removed() {
    let (_guard, root) = fresh();
    // Extensions match in any ASCII case: b.TEMP is as much junk as a.temp.
    files(&root, &["a.temp", "b.TEMP", "c.temp"]);
    assert_eq!(
        remove_empty_dir(&root, &Options::new())
            .expect("removed")
            .files_removed,
        3
    );
    assert!(!root.exists());
}

/// Brief: a `.py` file blocks the removal, which removes nothing.
#[test]
fn python_file_blocks_removal() {
    let (_guard, root) = fresh();
    // One junk file beside the offender: the refusal must leave it in place,
    // because nothing is removed unless everything can be.
    files(&root, &["a.temp", "script.py"]);
    match remove_empty_dir(&root, &Options::new()) {
        Err(JetsamError::ContainsNonJunk { path, reason }) => {
            assert_eq!(path, root.join("script.py"));
            assert_eq!(reason, NonJunkReason::Unlisted);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(root.join("a.temp").exists() && root.join("script.py").exists());
}

/// Brief: a nested tree of junk is removed recursively.
#[test]
fn nested_junk_is_removed_recursively() {
    let (_guard, root) = fresh();
    fs::create_dir_all(root.join("a/b")).expect("create directories");
    // Three levels, each with one junk file: three directories, three files.
    files(&root, &["x.temp", "a/.DS_Store", "a/b/Thumbs.db"]);
    let outcome = remove_empty_dir(&root, &Options::new().recursive(true)).expect("removed");
    assert_eq!((outcome.directories_removed, outcome.files_removed), (3, 3));
    assert!(!root.exists());
}

/// Brief: a non-junk file in a subdirectory blocks the recursive removal,
/// and nothing anywhere is removed.
#[test]
fn nested_non_junk_removes_nothing() {
    let (_guard, root) = fresh();
    fs::create_dir_all(root.join("a/b")).expect("create directories");
    // The offender is two levels down. The whole tree is checked before
    // anything is removed, so even x.temp at the top must survive.
    files(&root, &["x.temp", "a/.DS_Store", "a/b/notes.txt"]);
    assert!(matches!(
        remove_empty_dir(&root, &Options::new().recursive(true)),
        Err(JetsamError::ContainsNonJunk {
            reason: NonJunkReason::Unlisted,
            ..
        })
    ));
    for name in ["x.temp", "a/.DS_Store", "a/b/notes.txt"] {
        assert!(root.join(name).exists(), "{name} must survive");
    }
}

/// Brief: without recursion, a subdirectory blocks the removal.
#[test]
fn subdirectory_blocks_flat_removal() {
    let (_guard, root) = fresh();
    // Even an empty subdirectory blocks a removal that is not recursive.
    fs::create_dir(root.join("sub")).expect("create a subdirectory");
    assert!(matches!(
        remove_empty_dir(&root, &Options::new()),
        Err(JetsamError::ContainsNonJunk {
            reason: NonJunkReason::Subdirectory,
            ..
        })
    ));
    assert!(root.join("sub").exists());
}

/// Brief: a path that does not exist is `NotFound`.
#[test]
fn missing_path_is_not_found() {
    let (_guard, root) = fresh();
    // The error carries the path exactly as it was given.
    let missing = root.join("absent");
    assert!(
        matches!(remove_empty_dir(&missing, &Options::new().recursive(true)), Err(JetsamError::NotFound(path)) if path == missing)
    );
}

/// Brief: a file is `NotADirectory`.
#[test]
fn file_is_not_a_directory() {
    let (_guard, root) = fresh();
    files(&root, &["a.temp"]);
    assert!(matches!(
        // A regular file, however junk its name, is not a directory to remove.
        remove_empty_dir(root.join("a.temp"), &Options::new()),
        Err(JetsamError::NotADirectory {
            kind: FileKind::RegularFile,
            ..
        })
    ));
}

/// Unsafe junk blocks the removal and the reason names the rule.
#[test]
fn unsafe_junk_blocks_removal() {
    let (_guard, root) = fresh();
    // Listed, but unsafe: the message must name the rule and say why.
    files(&root, &["Cargo.lock"]);
    let error = remove_empty_dir(&root, &Options::new()).expect_err("refused");
    assert!(
        error.to_string().starts_with(&format!(
            "found non-junk entry '{}': extension \"lock\" lists it as lock, but not as safe to delete",
            root.join("Cargo.lock").display()
        )),
        "{error}"
    );
}

/// A check reports what would be removed and changes nothing.
#[test]
fn check_changes_nothing() {
    let (_guard, root) = fresh();
    fs::create_dir(root.join("a")).expect("create a directory");
    files(&root, &["x.temp", "a/y.temp"]);
    // The counts are those a removal would report, and nothing changes; the
    // same tree without recursion is refused, because of the subdirectory.
    let outcome = check_removable(&root, &Options::new().recursive(true)).expect("removable");
    assert_eq!(outcome.to_string(), "2 directories, 2 files");
    assert!(root.join("a/y.temp").exists());
    assert!(matches!(
        check_removable(&root, &Options::new()),
        Err(JetsamError::ContainsNonJunk { .. })
    ));
}

/// Outcomes describe themselves with correct plurals.
#[test]
fn outcomes_use_correct_plurals() {
    let outcome = |directories_removed, files_removed| RemoveOutcome {
        directories_removed,
        files_removed,
    };
    assert_eq!(outcome(1, 1).to_string(), "1 directory, 1 file");
    assert_eq!(outcome(0, 0).to_string(), "0 directories, 0 files");
    assert_eq!(outcome(2, 3).to_string(), "2 directories, 3 files");
    assert_eq!(outcome(2, 3).total(), 5);
    assert_eq!(RemoveOutcome::default().total(), 0);
}

#[cfg(unix)]
mod unix {
    //! Link handling through the public interface.

    use std::os::unix::fs::symlink;

    use super::*;

    /// A symbolic link to a directory is not a directory: nothing is
    /// followed or removed.
    #[test]
    fn link_to_directory_is_not_a_directory() {
        let (guard, root) = fresh();
        let link = guard.path().join("link");
        symlink(&root, &link).expect("create a link");
        assert!(matches!(
            remove_empty_dir(&link, &Options::new().recursive(true)),
            Err(JetsamError::NotADirectory {
                kind: FileKind::Symlink,
                ..
            })
        ));
        assert!(root.exists() && link.exists());
    }

    /// A link inside the tree blocks the removal, even when it points to
    /// junk.
    #[test]
    fn link_inside_tree_blocks_removal() {
        let (guard, root) = fresh();
        let outside = guard.path().join("outside.temp");
        fs::write(&outside, b"").expect("create a file");
        symlink(&outside, root.join("link.temp")).expect("create a link");
        assert!(matches!(
            remove_empty_dir(&root, &Options::new().recursive(true)),
            Err(JetsamError::ContainsNonJunk {
                reason: NonJunkReason::NotRegular(FileKind::Symlink),
                ..
            })
        ));
        assert!(outside.exists());
    }
}
