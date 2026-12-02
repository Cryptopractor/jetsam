/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * Integration tests of is_junk_file and classify on real files: the cases
 * of the brief, and the edge cases of links, special files, permissions and
 * names that are not valid UTF-8.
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

//! Integration tests of [`jetsam::is_junk_file`] and [`jetsam::classify`].

use std::fs;
use std::path::{Path, PathBuf};

use jetsam::data::RuleKind;
use jetsam::{FileKind, JetsamError, NameVerdict, Options, classify, is_junk_file};
use tempfile::TempDir;

/// Whether these tests run on macOS, where `.DS_Store` and `._NAME` keep
/// their protection (a describer kept while anything it may describe
/// stays, a companion while its file stays); on every other platform they
/// are plain junk, whatever lies beside them (the owner's decision 7 of
/// 2nd December 2026). The library judges each platform's case on every
/// platform; the public functions tested here judge for the one they run
/// on.
const MAC: bool = cfg!(target_os = "macos");

/// Creates an empty regular file called `name` in `dir`, returning its path.
fn touch(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, b"").expect("create a test file");
    path
}

/// A fresh temporary directory for one test.
fn scratch() -> TempDir {
    tempfile::tempdir().expect("create a temporary directory")
}

/// Brief: a `.temp` file is junk.
#[test]
fn temp_file_is_junk() {
    let dir = scratch();
    // The extension "temp" is listed as safe (unlike "tmp", which can hold
    // the only copy of a document after a crash).
    assert!(is_junk_file(
        touch(dir.path(), "report.temp"),
        &Options::new()
    ));
}

/// Brief: a `.py` file is not junk.
#[test]
fn python_file_is_not_junk() {
    let dir = scratch();
    // "py" is not listed: the file is unlisted, not junk.
    let path = touch(dir.path(), "script.py");
    assert!(!is_junk_file(&path, &Options::new()));
    assert!(matches!(classify(&path), Ok(NameVerdict::Unlisted)));
}

/// Brief: `Thumbs.db` is junk.
#[test]
fn thumbs_db_is_junk() {
    let dir = scratch();
    assert!(is_junk_file(
        touch(dir.path(), "Thumbs.db"),
        &Options::new()
    ));
}

/// Brief: `report.pdf` is not junk.
#[test]
fn pdf_is_not_junk() {
    let dir = scratch();
    assert!(!is_junk_file(
        touch(dir.path(), "report.pdf"),
        &Options::new()
    ));
}

/// Brief: a path that does not exist is not junk, and classify says why.
#[test]
fn missing_path_is_not_junk() {
    let dir = scratch();
    // A junk name is not enough: nothing exists at the path.
    let path = dir.path().join("absent.temp");
    assert!(!is_junk_file(&path, &Options::new()));
    assert!(matches!(classify(&path), Err(JetsamError::NotFound(p)) if p == path));
    assert!(matches!(classify(""), Err(JetsamError::NotFound(_))));
}

/// Brief: a directory is not junk, even one named like junk.
#[test]
fn directory_is_not_junk() {
    let dir = scratch();
    // A directory named like junk is still a directory, never a junk file.
    let sub = dir.path().join("cache.temp");
    fs::create_dir(&sub).expect("create a directory");
    assert!(!is_junk_file(&sub, &Options::new()));
    assert!(!is_junk_file(dir.path(), &Options::new()));
    assert!(matches!(
        classify(&sub),
        Err(JetsamError::NotAFile {
            kind: FileKind::Directory,
            ..
        })
    ));
}

/// Brief: extensions match regardless of case.
#[test]
fn extension_case_is_ignored() {
    let dir = scratch();
    // Only ASCII letters are folded, which is all an extension can hold.
    for name in ["upper.TEMP", "mixed.Temp", "lower.temp"] {
        assert!(
            is_junk_file(touch(dir.path(), name), &Options::new()),
            "{name}"
        );
    }
}

/// Edge case: file names match case-sensitively.
#[test]
fn filename_case_matters() {
    let dir = scratch();
    // On a case-insensitive file system the two names are one file, so the
    // files live in separate directories.
    let lower = scratch();
    assert!(is_junk_file(
        touch(dir.path(), ".DS_Store"),
        &Options::new()
    ));
    assert!(!is_junk_file(
        touch(lower.path(), ".ds_store"),
        &Options::new()
    ));
}

/// Edge case: a listed but unsafe extension is not junk, and classify names
/// the rule.
#[test]
fn unsafe_rules_are_not_junk() {
    let dir = scratch();
    // "lock" is listed but unsafe: committed lockfiles must never be junk.
    let path = touch(dir.path(), "Cargo.lock");
    assert!(!is_junk_file(&path, &Options::new()));
    let verdict = classify(&path).expect("a regular file");
    assert!(matches!(verdict, NameVerdict::Unsafe(rule) if rule.key == "lock"));
}

/// Edge case: dotfiles are only junk by an exact name, a pattern, or an
/// extension after a second dot; files without an extension are not junk.
#[test]
fn dotfiles_and_extensionless_files() {
    let dir = scratch();
    // ".temp" has no extension (its only dot is its first character);
    // ".cache.temp" has "temp"; "README" and "trailing." have none.
    assert!(!is_junk_file(touch(dir.path(), ".temp"), &Options::new()));
    assert!(is_junk_file(
        touch(dir.path(), ".cache.temp"),
        &Options::new()
    ));
    assert!(!is_junk_file(touch(dir.path(), "README"), &Options::new()));
    assert!(!is_junk_file(
        touch(dir.path(), "trailing."),
        &Options::new()
    ));
}

/// Edge case: a path that runs through a file does not exist.
#[test]
fn path_through_a_file_does_not_exist() {
    let dir = scratch();
    // A file cannot have children: the path cannot exist.
    let file = touch(dir.path(), "plain.temp");
    assert!(matches!(
        classify(file.join("child.temp")),
        Err(JetsamError::NotFound(_))
    ));
}

/// Directory names are classified by the directory rules, and a companion
/// on disk is resolved against the file beside it.
#[test]
fn directories_and_companions() {
    assert!(matches!(
        jetsam::classify_directory_name("@eaDir"),
        NameVerdict::Describer(_)
    ));
    assert!(!jetsam::classify_directory_name(".DS_Store").is_junk());
    let dir = scratch();
    let companion = touch(dir.path(), "._photo.jpg");
    assert!(
        is_junk_file(&companion, &Options::new()),
        "an orphaned companion is junk"
    );
    touch(dir.path(), "photo.jpg");
    // Kept on every platform: elsewhere it is read, and an empty file is not
    // an AppleDouble file read with certainty (decision 14).
    assert!(
        !is_junk_file(&companion, &Options::new()),
        "a companion of a kept file is kept"
    );
}

/// An unsafe folder rule matches a folder name without regard to ASCII
/// case, the exact rule first and of two that fold alike the first in the
/// data; an unsafe directory pattern matches in any ASCII case after them;
/// junk and describer folder rules match their exact names alone, and only
/// ASCII letters fold (the owner's decisions of 2nd December 2026).
#[test]
fn unsafe_folder_names_in_any_ascii_case() {
    for (name, kind, key) in [
        (".Trashes", RuleKind::Directory, ".Trashes"),
        (".trashes", RuleKind::Directory, ".Trashes"),
        (".TRASHES", RuleKind::Directory, ".Trashes"),
        (".TRASH", RuleKind::Directory, ".Trash"),
        (".trash", RuleKind::Directory, ".Trash"),
        ("$recycle.bin", RuleKind::Directory, "$Recycle.Bin"),
        ("$RECYCLE.BIN", RuleKind::Directory, "$RECYCLE.BIN"),
        (".TRASH-1000", RuleKind::Directory, ".Trash-1000"),
        (".Trash-1000", RuleKind::Directory, ".Trash-1000"),
        (".Trash-1001", RuleKind::DirectoryPattern, ".Trash-*"),
        (".trash-1234", RuleKind::DirectoryPattern, ".Trash-*"),
        ("lost+FOUND", RuleKind::Directory, "lost+found"),
    ] {
        match jetsam::classify_directory_name(name) {
            NameVerdict::Unsafe(rule) => {
                assert_eq!((rule.kind, rule.key), (kind, key), "{name}");
                assert!(!rule.safe, "{name}");
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    // Safe folder rules match exactly; look-alikes outside ASCII and names
    // that no pattern matches stay unlisted.
    for name in [
        ".appledouble",
        "@EADIR",
        "@eadir",
        "__PYCACHE__",
        ".Tra\u{17f}hes",
        ".Trashes-1",
    ] {
        assert_eq!(
            jetsam::classify_directory_name(name),
            NameVerdict::Unlisted,
            "{name}"
        );
    }
    // A file is never judged by a folder rule, in any case.
    assert_eq!(jetsam::classify_name(".trash"), NameVerdict::Unlisted);
    assert_eq!(jetsam::classify_name(".Trash-1001"), NameVerdict::Unlisted);
}

/// A describer on disk is junk alone or beside junk, and kept beside
/// anything it may describe that is not junk.
#[test]
fn describers_are_settled_by_their_folder() {
    let dir = scratch();
    let store = touch(dir.path(), ".DS_Store");
    assert!(
        is_junk_file(&store, &Options::new()),
        "alone, it describes nothing"
    );
    touch(dir.path(), "a.temp");
    touch(dir.path(), "._gone.jpg");
    fs::create_dir(dir.path().join("@eaDir")).expect("create a describer folder");
    assert!(
        is_junk_file(&store, &Options::new()),
        "beside junk only, it describes nothing worth keeping"
    );
    let photo = touch(dir.path(), "photo.jpg");
    assert_eq!(
        matches!(classify(&store), Ok(NameVerdict::Describer(_))),
        MAC,
        "beside a photo, it may hold the photo's Finder comment (on macOS)"
    );
    fs::remove_file(&photo).expect("remove the photo");
    fs::create_dir(dir.path().join("sub")).expect("create a subdirectory");
    assert_eq!(
        is_junk_file(&store, &Options::new()),
        !MAC,
        "a subdirectory is described too (on macOS)"
    );
}

#[cfg(unix)]
mod unix {
    //! Edge cases that need Unix file types and permissions.

    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::process::Command;

    use super::*;

    /// A symbolic link is never junk, even named like junk and pointing at
    /// junk, and even when it dangles.
    #[test]
    fn symlinks_are_never_junk() {
        let dir = scratch();
        // A link to junk, a dangling link and a link to a directory: all links,
        // none junk, none followed.
        let target = touch(dir.path(), "target.temp");
        let link = dir.path().join("link.temp");
        symlink(&target, &link).expect("create a symbolic link");
        assert!(!is_junk_file(&link, &Options::new()));
        assert!(matches!(
            classify(&link),
            Err(JetsamError::NotAFile {
                kind: FileKind::Symlink,
                ..
            })
        ));
        let dangling = dir.path().join("dangling.temp");
        symlink(dir.path().join("nowhere"), &dangling).expect("create a dangling link");
        assert!(!is_junk_file(&dangling, &Options::new()));
        assert!(matches!(
            classify(&dangling),
            Err(JetsamError::NotAFile {
                kind: FileKind::Symlink,
                ..
            })
        ));
        // A link to a directory is a link, not a directory.
        let dir_link = dir.path().join("dir-link");
        symlink(dir.path(), &dir_link).expect("create a directory link");
        assert!(matches!(
            classify(&dir_link),
            Err(JetsamError::NotAFile {
                kind: FileKind::Symlink,
                ..
            })
        ));
    }

    /// A companion is kept when the thing it accompanies is a link or a
    /// pipe: only a missing file, a junk file or a junk folder releases it.
    #[test]
    fn companions_of_special_files_are_kept() {
        let dir = scratch();
        touch(dir.path(), "target.txt");
        symlink(dir.path().join("target.txt"), dir.path().join("link")).expect("create a link");
        let companion = touch(dir.path(), "._link");
        assert!(matches!(
            classify(&companion),
            Ok(NameVerdict::Companion(_))
        ));
        let status = Command::new("mkfifo")
            .arg(dir.path().join("pipe"))
            .status()
            .expect("run mkfifo");
        assert!(status.success());
        let companion = touch(dir.path(), "._pipe");
        assert!(!is_junk_file(&companion, &Options::new()));
    }

    /// A named pipe and a socket are never junk, whatever their names.
    #[test]
    fn special_files_are_never_junk() {
        let dir = scratch();
        // Special files carry junk names here on purpose: the name never decides
        // for anything that is not a regular file.
        let fifo = dir.path().join("pipe.temp");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(status.success());
        assert!(!is_junk_file(&fifo, &Options::new()));
        assert!(matches!(
            classify(&fifo),
            Err(JetsamError::NotAFile {
                kind: FileKind::Fifo,
                ..
            })
        ));
        let socket = dir.path().join("sock.temp");
        let _listener = UnixListener::bind(&socket).expect("bind a socket");
        assert!(matches!(
            classify(&socket),
            Err(JetsamError::NotAFile {
                kind: FileKind::Socket,
                ..
            })
        ));
    }

    /// Device files are recognised as such.
    #[test]
    fn devices_are_never_junk() {
        assert!(matches!(
            classify("/dev/null"),
            Err(JetsamError::NotAFile {
                kind: FileKind::CharDevice,
                ..
            })
        ));
        // Any block device will do; skip quietly where /dev has none.
        let block = fs::read_dir("/dev")
            .expect("read /dev")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| {
                use std::os::unix::fs::FileTypeExt;
                fs::symlink_metadata(path)
                    .is_ok_and(|metadata| metadata.file_type().is_block_device())
            });
        if let Some(block) = block {
            assert!(matches!(
                classify(&block),
                Err(JetsamError::NotAFile {
                    kind: FileKind::BlockDevice,
                    ..
                })
            ));
        }
    }

    /// A file that cannot be examined for lack of permission is an I/O
    /// error to classify, and not junk.
    #[test]
    fn permission_errors_are_reported() {
        let dir = scratch();
        let locked = dir.path().join("locked");
        fs::create_dir(&locked).expect("create a directory");
        let inside = touch(&locked, "inside.temp");
        // Without search permission on its folder, the file cannot be examined.
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        // The superuser ignores permissions; the assertion only holds for
        // an ordinary user.
        let restricted = fs::read_dir(&locked).is_err();
        let result = classify(&inside);
        let junk = is_junk_file(&inside, &Options::new());
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        if restricted {
            assert!(matches!(result, Err(JetsamError::Io { .. })), "{result:?}");
            assert!(!junk, "an unexaminable file must not be junk");
        }
        // With permission restored, the same file is junk again.
        assert!(is_junk_file(&inside, &Options::new()));
    }

    /// A name that is not valid UTF-8 is still classified by its bytes.
    /// (macOS file systems reject such names, so the test runs on Linux.)
    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_names_are_classified() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let dir = scratch();
        // Bytes 0xFF 0xFE are not UTF-8; the extension is still found and matched.
        let path = dir.path().join(OsStr::from_bytes(b"\xff\xfe.temp"));
        fs::write(&path, b"").expect("create a file with a non-UTF-8 name");
        assert!(is_junk_file(&path, &Options::new()));
        let path = dir.path().join(OsStr::from_bytes(b"\xff\xfe.py"));
        fs::write(&path, b"").expect("create a file with a non-UTF-8 name");
        assert!(!is_junk_file(&path, &Options::new()));
    }
}

/// With the unsafe option, a file that only overridable unsafe rules match
/// is junk, and counts as junk beside a describer; a name that a rule that
/// is not overridable also matches is not; the classification itself is
/// unchanged, and says that its rule is overridable; `recursive` means
/// nothing to a file.
#[test]
fn the_unsafe_option_judges_overridable_files_as_junk() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let plain = Options::new();
    let allowing = Options::new().allow_unsafe(true);
    let backup = touch(dir.path(), "report.bak");
    assert!(!is_junk_file(&backup, &plain));
    assert!(is_junk_file(&backup, &allowing));
    assert!(is_junk_file(&backup, &allowing.recursive(true)));
    assert!(!is_junk_file(&backup, &plain.recursive(true)));
    assert!(matches!(
        classify(&backup),
        Ok(NameVerdict::Unsafe(rule)) if rule.key == "bak" && rule.overridable
    ));
    // A describer beside the backup: kept while the backup is not junk, and
    // junk with the option, which makes the backup junk too.
    let store = touch(dir.path(), ".DS_Store");
    assert_eq!(is_junk_file(&store, &plain), !MAC);
    assert!(is_junk_file(&store, &allowing));
    // Fail closed: an Emacs lock beside them is not overridable, and keeps
    // the describer with the option too.
    let lock = touch(dir.path(), ".#report.bak");
    assert!(!is_junk_file(&lock, &allowing));
    assert_eq!(is_junk_file(&store, &allowing), !MAC);
}

/// Off macOS a `.DS_Store` is plain junk whatever lies beside it, and a
/// `._NAME` beside a file that stays is read once its quiet period has
/// passed; on macOS both keep their protection; the folder describers are
/// describers everywhere.
#[test]
fn the_macos_metadata_is_protected_on_macos_alone() {
    let dir = scratch();
    touch(dir.path(), "notes.txt");
    let store = touch(dir.path(), ".DS_Store");
    let companion = touch(dir.path(), "._notes.txt");
    let plain = Options::new();
    assert_eq!(is_junk_file(&store, &plain), !MAC);
    assert_eq!(jetsam::is_junk_name(".DS_Store", &plain), !MAC);
    // A ._NAME beside a file that stays: kept on macOS; elsewhere read once
    // its quiet period (ten minutes from the newest of its times) has
    // passed, and kept unless it is an AppleDouble file without a resource
    // fork with content (decision 14); by name alone a companion
    // everywhere.
    assert!(!is_junk_file(&companion, &plain));
    assert!(!jetsam::is_junk_name("._notes.txt", &plain));
    // One just written is within that period, and is kept everywhere
    // whatever it holds. Its times cannot be set back past the period here:
    // Unix sets the change time on every change, and the standard library
    // of Windows sets no change time either. The reading of an older one is
    // tested with the clock of the judgement set forward instead: the unit
    // tests of src/is_junk.rs and the cleaning's, and the conformance cases
    // that give `minutes-later`.
    let mut empty_of_forks = Vec::new();
    empty_of_forks.extend_from_slice(&0x0005_1607_u32.to_be_bytes());
    empty_of_forks.extend_from_slice(&0x0002_0000_u32.to_be_bytes());
    empty_of_forks.extend_from_slice(&[0; 16]);
    empty_of_forks.extend_from_slice(&0_u16.to_be_bytes());
    fs::write(&companion, &empty_of_forks).expect("write the companion");
    assert!(!is_junk_file(&companion, &plain), "within its quiet period");
    for name in [".AppleDouble", "@eaDir"] {
        assert!(matches!(
            jetsam::classify_directory_name(name),
            NameVerdict::Describer(rule) if rule.protected_on.is_none()
        ));
    }
}

/// Decision 15, as amended: a judgement of a file on disk reads the
/// system's list of files to rename or delete at the next restart (on
/// Windows, from the registry; elsewhere there is none) and gives a listed
/// file a verdict of its own. A file just made, which no installer has
/// listed, is judged by its name, and the verdict on it and the answer of
/// `is_junk_file` agree; a name alone never gives the verdict of the list.
#[test]
fn files_on_disk_are_judged_with_the_list_of_reboot_operations() {
    let dir = scratch();
    for (name, junk) in [("report.temp", true), ("script.py", false)] {
        let path = touch(dir.path(), name);
        let verdict = classify(&path).expect("a regular file");
        assert_ne!(verdict, NameVerdict::PendingReboot, "{name}");
        assert_eq!(verdict.is_junk(), junk, "{name}");
        assert_eq!(is_junk_file(&path, &Options::new()), junk, "{name}");
        assert_ne!(jetsam::classify_name(name), NameVerdict::PendingReboot);
    }
}
