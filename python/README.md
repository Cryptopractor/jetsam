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

is_junk_file("report.tmp")  # True if it is a regular file named like junk
classify_name("Cargo.lock").verdict  # Verdict.UNSAFE: listed, but never junk
classify_name("Cargo.lock").rule.note  # why: Cargo.lock, yarn.lock... are source files
classify_directory_name("@eaDir").verdict  # Verdict.JUNK: a junk folder, removed whole
classify("USB/._holiday.jpg").verdict  # Verdict.COMPANION while holiday.jpg is there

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
| `check_removable(path, recursive=False)` | What `remove_empty_dir` would remove; changes nothing. |
| `extensions()`, `filenames()`, `directories()`, `patterns()`, `find_extension()`, `find_filename()`, `find_directory()` | The rules themselves. |

## How a name is decided

- A **regular file** is junk when its name matches a rule marked *safe*:
  first the exact file names (`.DS_Store`, `Thumbs.db`, `.directory`), then
  the patterns (`~$*`, `.thumbdata*`), then the extension after the last dot,
  compared without regard to ASCII case (`tmp`, `crdownload`). Any matching
  rule that is not safe wins: such a name is never junk.
- A **companion** such as `._holiday.jpg`, which macOS writes beside
  `holiday.jpg` on volumes without extended attributes, is junk only once
  the file it accompanies is gone, or is junk itself.
- A **folder** is compared with the exact folder names: `@eaDir` (Synology
  thumbnails) and `.AppleDouble` (Netatalk) are junk and are removed whole,
  whatever they hold; `.Trashes`, `.Spotlight-V100`, `.fseventsd` and `.vol`
  are listed as unsafe and stop any removal that meets them.
- **Forms never cross**: a symbolic link, a pipe or a device is never junk,
  a folder named `.DS_Store` is not the junk file, and a file named `@eaDir`
  is not the junk folder.

The data holds 150 extensions (34 safe), 18 file names (9 safe), 6 folder
names (2 safe) and 11 patterns (3 safe). A rule is safe only if deleting a
match can neither destroy data that exists nowhere else nor stop a program
from working, under **every** common meaning of the name: `Cargo.lock`,
SQLite `-wal` files, logs, backups and game saves are therefore never junk.

## What it promises

- **`remove_empty_dir` never removes anything that is not junk**, even if the
  tree changes while it runs. It checks the whole tree first (so a refused
  tree is left untouched, and the error names the first offending entry),
  then removes, checking every entry again; on POSIX systems it works
  through directory descriptors and never follows a symbolic link, so a
  directory swapped for a link cannot redirect it.
- Without `recursive`, any ordinary subdirectory, even an empty one, blocks
  the removal; junk folders are removed whole either way.
- A removal that is interrupted part-way (the tree changed, or the system
  refused something that could not be predicted) raises
  `IncompleteRemovalError` with the count of what was removed, all of it
  junk.

## Exceptions

All derive from `JunkCleanerError`: `PathNotFoundError` (also a
`FileNotFoundError`), `NotADirectoryError` (also the built-in),
`NotAFileError`, `ContainsNonJunkError` (`path`, `entry_name`, `reason`,
`rule`, `kind`), `JunkCleanerIOError` (also an `OSError`),
`IncompleteRemovalError` (`removed`, with the cause as `__cause__`) and
`DataError`.

## More

The README of the jetsam repository documents the decision rules in full,
the safety policy and every safe rule, the removal algorithm and its
guarantees, the data schema and how to contribute to it, the platforms
tested, and the known limitations.

## Licence

GNU General Public License, version 3 or later. See `LICENSE`.
