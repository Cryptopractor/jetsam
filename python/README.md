# junk-cleaner

**Detect junk and temporary files by name, and remove directory trees that
contain nothing else — without ever deleting anything that is not junk.**

`junk-cleaner` is the Python half of the jetsam project (Python 3.11 or
later, no dependencies). It shares one canonical, reviewed data source of
junk extensions, file names, folder names and name patterns with the Rust
crate `jetsam`, and both pass the same conformance tests, so they give the
same answers, down to which offending entry a refused removal names first.

## Installation

```console
$ pip install junk-cleaner
```

## Use

```python
from junk_cleaner import (
    ContainsNonJunkError,
    check_removable,
    classify,
    classify_directory_name,
    classify_name,
    is_junk_file,
    remove_empty_dir,
)

is_junk_file("report.temp")  # True if it is a regular file named like junk
is_junk_file("~WRD0001.tmp")  # False: a .tmp file can be the only copy of a document
classify_name("Cargo.lock").verdict  # Verdict.UNSAFE: listed, but never junk
classify_name("Cargo.lock").rule.note  # why: Cargo.lock, yarn.lock... are source files
classify_directory_name("@eaDir").verdict  # Verdict.DESCRIBER: junk once it describes nothing
classify("USB/._holiday.jpg").verdict  # Verdict.COMPANION while holiday.jpg is there
classify("Photos/.DS_Store").verdict  # Verdict.DESCRIBER while a photo is beside it

print(check_removable("Holiday", recursive=True))  # "2 directories, 3 files"; nothing removed

try:
    removed = remove_empty_dir("Holiday", recursive=True)
except ContainsNonJunkError as error:
    print(f"kept {error.path}: {error.reason}")  # nothing was removed
else:
    print(f"removed {removed}")
```

| Function | Answers |
|----------|---------|
| `is_junk_file(path)` | Is it an existing regular file with a junk name? Any failure answers `False`. |
| `classify(path)` | The same, with the verdict and the rule, raising for paths that do not exist or are not regular files. |
| `classify_name(name)`, `is_junk_name(name)` | Decide a file name alone, without touching the file system. |
| `classify_directory_name(name)` | Decide a folder name alone. |
| `remove_empty_dir(path, recursive=False)` | Remove a directory, or a tree, that holds nothing but junk. |
| `check_removable(path, recursive=False)` | What `remove_empty_dir` would remove; changes nothing that outlasts it (on Windows, see the check's mark below). |
| `extensions()`, `filenames()`, `directories()`, `patterns()`, `find_extension()`, `find_filename()`, `find_directory()` | The rules themselves. |

## How a name is decided

- A **regular file** is junk when its name matches a rule marked *safe*. An
  exact file name (`Thumbs.db`, `.directory`) decides alone. Otherwise any
  matching pattern or extension that is not safe wins, so such a name is
  never junk; then the first matching safe pattern (`.thumbdata*`); then the
  extension after the last dot, compared without regard to ASCII case
  (`temp`, `crdownload`).
- A **companion** such as `._holiday.jpg`, which macOS writes beside
  `holiday.jpg` on volumes without extended attributes, is junk only once
  the file it accompanies is gone, or is junk itself.
- A **describer** holds metadata about the other entries of its folder: the
  `.DS_Store` of the Finder (comments, for example), the `.AppleDouble`
  folder of Netatalk and the `@eaDir` folder of a Synology NAS. It is junk
  only once nothing it describes is left beside it.
- A **folder** is compared with the exact folder names: `@eaDir` and
  `.AppleDouble` are removed whole, whatever they hold, once nothing beside
  them needs them; `.Trashes`, `.Spotlight-V100`, `.fseventsd` and `.vol`
  are listed as unsafe and stop any removal that meets them, and a folder
  inside one of them is never removed.
- **Forms never cross**: a symbolic link, a pipe or a device is never junk,
  a folder named `.DS_Store` is not the junk file, and a file named `@eaDir`
  is not the junk folder.

The data holds 247 extensions (63 safe), 36 file names (19 safe), 67 folder
names (20 safe) and 30 patterns (12 safe). A rule is safe only if deleting a
match can neither destroy data that exists nowhere else nor stop a program
from working, under **every** common meaning of the name: `Cargo.lock`,
SQLite `-wal` files, logs, backups, game saves and `.tmp` files (which Word,
KeePass and others can leave as the only copy of a document) are therefore
never junk.

## What it promises

- **`remove_empty_dir` never removes anything that is not junk.** It checks
  the whole tree first (so a refused tree is left untouched, and the error
  names the first offending entry), then removes, checking every entry
  again; companions and describers go last, each after a fresh look at what
  they describe. On POSIX systems it works through directory descriptors and
  never follows a symbolic link, so a directory swapped for a link cannot
  redirect it, and a file system mounted in the tree is never entered.
- On Windows it works through directory handles, through ctypes (no
  dependency): every entry is opened by its exact name relative to its
  folder's handle, never following a junction, a symbolic link or any other
  reparse point; every folder is listed through its own handle; and each
  entry is examined and deleted through one handle that shares no deletion
  (with POSIX semantics where the file system has them), so that no other
  program can rename or delete it in between. A junk folder swapped for a
  junction during the removal cannot send it outside the tree. On a network
  share, where the server resolves names by path, every entry opened must be
  the object its folder's listing identified, and a share whose listings
  identify nothing (no file IDs, or only zeros) is refused. Refused before
  anything is removed, in the words of the Rust crate: a folder carrying
  named data streams; an entry that another program holds open in a way
  that the removal cannot share, or is deleting and still holds; a file
  that a running program has loaded; one that another program's
  opportunistic lock would hold, never let go of; one on a write-protected
  medium or a read-only share; and, on a network share, FAT or exFAT, where
  a deletion takes effect only once every program has closed the file, a
  file that another program has open. To learn of a loaded program or an
  opportunistic lock, the check marks each entry for deletion and clears
  the mark again. The mark may be cancelled, but its clearing never is: the
  check waits for it for as long as it takes, tries it again while it fails
  and the entry stays marked, keeps a Ctrl+C until it has answered, and
  closes its handle only on an unmarked entry. The clearing takes no time
  as a rule, but it may wait; while the entry is marked, a program that
  opens it is told that it is being deleted, and should the process be
  killed (or ended) then, the entry (junk already judged) would go once
  every program had closed it (as it could, too, should a second interrupt
  reach one of the few instructions that Python lets no guard cover, right
  after a first). The path-based backend that Windows used before remains,
  for the tests.
- No folder being emptied may leave its place: on Windows the removal pins
  every folder it holds, so that no other program can rename, move or
  delete it until the removal lets it go (a Samba server, which most NAS
  devices run, holds the folders against its other SMB clients only);
  elsewhere, before every deletion, the parent of the target must still lie
  where it was found, and every folder below it must still be the folder
  under its name. A folder moved out of the tree is never emptied where it
  went. On Windows a file another program holds is waited for briefly, and
  a deletion that another program's opportunistic lock holds is made on a
  thread of its own and cancelled after about a tenth of a second, so that
  neither a lock nor Ctrl+C is ever kept waiting; only a deletion that has
  taken effect is counted. Whether the target lies inside a folder listed
  as unsafe (a volume's Trash) is decided on the path the system reads back
  from the opened parent, or else on its canonical path once that is shown
  to be the parent's, never on the path as typed. On Windows the path given
  is read as Win32 reads it, unless it is verbatim (`\\?\`) or in the form
  of the NT namespace (`\??\`).
- Without `recursive`, any ordinary subdirectory, even an empty one, blocks
  the removal; junk folders are removed whole either way.
- A removal that is interrupted part-way (the tree changed, another
  program opened one of its entries in a way that the removal cannot share,
  or the system refused something that could not be predicted) raises
  `IncompleteRemovalError` with the count of what was removed, all of it
  junk.

## Exceptions

All derive from `JunkCleanerError`: `PathNotFoundError` (also a
`FileNotFoundError`), `NotADirectoryError` (also the built-in; import it by
name, as `from junk_cleaner import *` leaves it out so as not to hide the
built-in), `NotAFileError`, `ContainsNonJunkError` (`path`, `entry_name`,
`reason`, `rule`, `kind`), `JunkCleanerIOError` (also an `OSError`),
`IncompleteRemovalError` (`removed`, with the cause as `__cause__`) and
`DataError`. All of them survive `pickle`, so they cross the boundary of a
`ProcessPoolExecutor`.

## More

The README of the jetsam repository documents the decision rules in full,
the safety policy and every safe rule, the removal algorithm and its
guarantees, the data schema and how to contribute to it, the platforms
tested, and the known limitations.

## Licence

GNU General Public License, version 3 or later. See `LICENSE`.
