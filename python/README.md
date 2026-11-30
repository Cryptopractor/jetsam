# junk-cleaner

**Detect junk and temporary files by name, and remove directory trees that
contain nothing else — without ever deleting anything that is not junk.**

`junk-cleaner` is the Python half of the jetsam project (Python 3.11 or
later, no dependencies). It shares one canonical, reviewed list of junk
extensions, file names and name patterns with the Rust crate `jetsam`, and
both pass the same conformance tests, so they give the same answers.

## Installation

```console
$ pip install junk-cleaner
```

## Use

```python
from junk_cleaner import (
    ContainsNonJunkError,
    check_removable,
    classify_name,
    is_junk_file,
    remove_empty_dir,
)

is_junk_file("report.tmp")  # True if it is a regular file named like junk
classify_name("Cargo.lock").rule  # the rule that decided: extension "lock", not safe

print(check_removable("Holiday", recursive=True))  # "2 directories, 3 files"; nothing removed

try:
    removed = remove_empty_dir("Holiday", recursive=True)
except ContainsNonJunkError as error:
    print(f"kept {error.path}: {error.reason}")  # nothing was removed
else:
    print(f"removed {removed}")
```

## What it promises

- **Only regular files are ever junk**, and only when their name matches a
  rule marked *safe*: a rule is safe only if deleting a matching file can
  neither destroy data that exists nowhere else nor stop a program from
  working, under **every** common meaning of the name. `Cargo.lock`, SQLite
  `-wal` files, logs, backups and game saves are therefore never junk.
- **Symbolic links are never followed**, and never junk.
- **`remove_empty_dir` never removes anything that is not junk**, even if the
  tree changes while it runs. It checks the whole tree first (so a refused
  tree is left untouched, and the error names the first offending entry),
  then removes, checking every entry again; on POSIX systems it works
  through directory descriptors, so a directory swapped for a link cannot
  redirect it. A removal that is interrupted part-way raises
  `IncompleteRemovalError` with the count of what was removed.

## Exceptions

All derive from `JunkCleanerError`: `PathNotFoundError` (also a
`FileNotFoundError`), `NotADirectoryError` (also the built-in),
`NotAFileError`, `ContainsNonJunkError` (`path`, `entry_name`, `reason`,
`rule`, `kind`), `JunkCleanerIOError` (also an `OSError`),
`IncompleteRemovalError` (`removed`) and `DataError`.

## More

The README of the jetsam repository documents how names are decided, the
safety policy and its figures, the removal algorithm and its guarantees, the
data and how to contribute to it, and the known limitations.

## Licence

GNU General Public License, version 3 or later. See `LICENSE`.
