# jetsam / junk-cleaner

**Detect junk and temporary files by name, and remove directory trees that
contain nothing else — without ever deleting anything that is not junk.**

[![crates.io](https://img.shields.io/crates/v/jetsam.svg)](https://crates.io/crates/jetsam)
[![docs.rs](https://img.shields.io/docsrs/jetsam)](https://docs.rs/jetsam)
[![PyPI](https://img.shields.io/pypi/v/junk-cleaner.svg)](https://pypi.org/project/junk-cleaner/)
[![Licence: GPL-3.0-or-later](https://img.shields.io/badge/licence-GPL--3.0--or--later-blue.svg)](LICENSE)

This repository holds two libraries that share one canonical, reviewed data
source of junk extensions, file names and name patterns:

- **`jetsam`**, a Rust crate: a library and two command-line programs,
  `is-junk-file` and `remove-empty-dir`;
- **`junk-cleaner`**, a Python package (Python 3.11 or later, no
  dependencies).

Both expose the same two operations, `is_junk_file(path)` and
`remove_empty_dir(path, recursive)`, and both pass the same conformance
tests, so they give the same answer, down to which offending file a refused
removal names first.

> The crates.io, docs.rs and PyPI badges show "not found" until the first
> release is published. Both names were free on 30th November 2026.

---

## Contents

1. [What it is for](#what-it-is-for)
2. [Quick start](#quick-start)
3. [The command-line programs](#the-command-line-programs)
4. [The libraries](#the-libraries)
5. [How a name is decided](#how-a-name-is-decided)
6. [What "safe" means](#what-safe-means)
7. [How a removal works, and what it guarantees](#how-a-removal-works-and-what-it-guarantees)
8. [Platforms](#platforms)
9. [The data, and how to contribute to it](#the-data-and-how-to-contribute-to-it)
10. [Development](#development)
11. [Departures from the original brief](#departures-from-the-original-brief)
12. [Known limitations](#known-limitations)
13. [Licence](#licence)

---

## What it is for

Folders that look empty often are not: a `.DS_Store` left by Finder, a
`Thumbs.db` left by Windows Explorer, a stale `report.tmp`. `remove-empty-dir`
removes such a folder — or a whole tree of them — when everything in it is
junk, and refuses, naming the culprit, when anything is not.

The hard part is deciding what junk is. A name is all there is to go on, and
names are ambiguous: `.lock` is a stale lock file *and* `Cargo.lock`; `.log`
is a log *and* LevelDB's write-ahead log inside every Chrome profile; `.sav`
is a game save *and* an SPSS data set; `.hex` is a hex dump *and* firmware.
Each of the 150 extensions was researched for **every** common meaning, with
the evidence recorded, and the 31 exact names and patterns are documented
system, editor and application files; a rule is marked safe only when no
common meaning holds data that exists nowhere else (see
[What "safe" means](#what-safe-means)).

## Quick start

### Rust

```toml
# Cargo.toml
[dependencies]
jetsam = "0.1"
# Or, for the library alone, without the command-line programs and clap:
# jetsam = { version = "0.1", default-features = false }
```

```rust
use jetsam::{is_junk_file, remove_empty_dir, JetsamError};

// True if it exists, is a regular file, and its name is junk.
let junk = is_junk_file("Downloads/setup.exe.crdownload");
println!("junk: {junk}");

match remove_empty_dir("old-folder", true) {
    Ok(removed) => println!("removed {removed}"), // "removed 2 directories, 3 files"
    Err(JetsamError::ContainsNonJunk { path, reason }) => {
        eprintln!("kept: {} ({reason})", path.display());
    }
    Err(other) => eprintln!("error: {other}"),
}
```

The command-line programs: `cargo install jetsam` (once published), or
`cargo install --path .` from this repository.

### Python

```console
$ pip install junk-cleaner            # once published
$ pip install -e 'python[dev]'        # from this repository, with the test tools
```

```python
from junk_cleaner import ContainsNonJunkError, is_junk_file, remove_empty_dir

is_junk_file("Downloads/setup.exe.crdownload")   # True if it is a regular file

try:
    removed = remove_empty_dir("old-folder", recursive=True)
    print(f"removed {removed}")                   # "removed 2 directories, 3 files"
except ContainsNonJunkError as error:
    print(f"kept: {error.path} ({error.reason})")
```

## The command-line programs

Both programs answer `-h`/`--help` (usage, version and licence) and
`-v`/`--version` (version, licence and warranty disclaimer). Counts are
printed with the singular or plural each needs and with the thousand
separator of the locale (`LC_ALL`, `LC_NUMERIC`, `LANG`): `1,234 files` in
British English, `1.234 files` in German, and with a narrow no-break space
between the groups in French.

### `is-junk-file [--explain] PATH`

Prints `true` and exits with 0 if the file is junk, prints `false` and exits
with 1 if it is not, and reports an error and exits with 2 if `PATH` does not
exist, is not a regular file (a directory, a symbolic link, a device…) or
cannot be examined. `--explain` adds the rule that decided, its category,
whether it is safe and why.

```console
$ is-junk-file report.tmp
true
$ is-junk-file --explain Cargo.lock
false
extension "lock", lock, not safe to delete: Lock or marker file (Firefox parent.lock, Minecraft session.lock); also Cargo.lock, yarn.lock, Gemfile.lock, composer.lock and poetry.lock, which are source files.
$ is-junk-file Holiday
is-junk-file: error: not a regular file: 'Holiday' is a directory
```

### `remove-empty-dir [--recursive] [--dry-run] PATH`

Removes the directory `PATH` if it holds nothing but junk files. With
`-r`/`--recursive` it removes the whole tree if every directory in it holds
only junk; without it, any subdirectory (even an empty one) blocks the
removal. `-n`/`--dry-run` checks and reports, and removes nothing.

```console
$ remove-empty-dir Holiday
remove-empty-dir: not removed: found non-junk entry 'Holiday/raw': it is a subdirectory, and the removal is not recursive
$ remove-empty-dir --dry-run --recursive Holiday
would remove 2 directories, 3 files
$ remove-empty-dir -r Holiday
removed 2 directories, 3 files
$ remove-empty-dir -r old-project
remove-empty-dir: not removed: found non-junk entry 'old-project/build.log': extension "log" lists it as temp, but not as safe to delete: Plain-text log written by operating systems, servers, installers and applications; a diagnostic and audit record that exists nowhere else.
```

| Exit status | `is-junk-file`                         | `remove-empty-dir`                                              |
|-------------|----------------------------------------|-----------------------------------------------------------------|
| 0           | the file is junk                       | removed (with `--dry-run`: would be removed)                    |
| 1           | the file is not junk                   | refused: the tree holds something that is not junk; nothing removed |
| 2           | not found, not a regular file, I/O error, usage error | not found, not a directory, I/O or permission error, usage error; nothing removed |
| 3           | —                                      | the removal began and stopped part-way; only junk was removed   |

## The libraries

| Rust (`jetsam`)                          | Python (`junk_cleaner`)                         | Purpose |
|------------------------------------------|-------------------------------------------------|---------|
| `is_junk_file(path) -> bool`             | `is_junk_file(path) -> bool`                    | The brief's question; any failure answers `false`. |
| `classify(path) -> Result<NameVerdict>`  | `classify(path) -> NameVerdict`                 | The same, telling "not found", "not a regular file" and I/O errors apart, with the deciding rule. |
| `classify_name(name)`, `is_junk_name(name)` | `classify_name(name)`, `is_junk_name(name)`  | Decide by name alone, without touching the file system. |
| `remove_empty_dir(path, recursive) -> Result<RemoveOutcome>` | `remove_empty_dir(path, recursive=False) -> RemoveOutcome` | Remove a tree of junk. |
| `check_removable(path, recursive)`       | `check_removable(path, recursive=False)`        | What `remove_empty_dir` would remove; changes nothing. |
| `data::{extensions, filenames, patterns, find_extension, find_filename}` | the same functions at the top level | The rules themselves (`Rule`: kind, key, category, safe, note). |

Errors: Rust's `JetsamError` has the variants `NotFound`, `NotADirectory`,
`NotAFile`, `ContainsNonJunk { path, reason }`, `Io { path, source }` and
`Incomplete { removed, source }`. Python raises `PathNotFoundError` (also a
`FileNotFoundError`), `NotADirectoryError` (also the built-in of that name),
`NotAFileError`, `ContainsNonJunkError` (with `path`, `entry_name`,
`reason`, `rule`, `kind`), `JunkCleanerIOError` (also an `OSError`) and
`IncompleteRemovalError` (with `removed`, and the cause as `__cause__`), all
subclasses of `JunkCleanerError`.

The full Rust documentation is built with `make doc`; the Python package's
docstrings carry the same, with examples that run as tests.

## How a name is decided

A name is compared — as the bytes the operating system stores, so names that
are not valid UTF-8 are classified too — with the rules, most specific first:

1. an **exact file name** (`.DS_Store`, `Thumbs.db`), compared case-sensitively;
2. the **patterns** (`~$*`, `.thumbdata*`), in which `*` stands for any run of
   characters; if any matching pattern is not safe it decides, otherwise the
   first matching pattern in the data decides;
3. the **extension** — the text after the last dot — compared
   case-insensitively for ASCII letters only (so `REPORT.TMP` is junk, while
   no non-ASCII look-alike of a letter ever matches). A name has no extension when
   it has no dot, when its only dot is its first character (`.profile`), or
   when it ends with a dot.

A safe rule makes the name junk; an unsafe rule makes it known but not junk;
no rule leaves it unlisted. On disk, only a **regular file** is ever junk:
symbolic links are never followed and never junk, and neither are
directories, pipes, sockets or devices.

## What "safe" means

> A rule is safe only if deleting a matching file, while the program that
> created it is not running, can neither destroy data that exists nowhere
> else nor stop any program from working — **and** no widely used program
> gives the same name to files that would fail that test.

Temporary and scratch files, caches, thumbnails, automatically rebuilt
indexes, view-state metadata, compiler intermediates and incomplete
downloads qualify. Backups, logs, crash dumps, lock and owner files, swap
and auto-recovery files, write-ahead logs, registry and system databases,
and anything with a common user-content meaning do not; they stay in the
data, marked unsafe, with the reason in their note, so that every refusal
can explain itself.

| Rules       | Total | Safe | Not safe |
|-------------|------:|-----:|---------:|
| Extensions  | 150   | 34   | 116      |
| File names  | 21    | 8    | 13       |
| Patterns    | 10    | 2    | 8        |

The safe ones: the extensions `tmp`, `temp`, the incomplete downloads
(`crdownload`, `download`, `partial`, `adadownload`, `dtapart`, `mxdl`),
audio peak and waveform caches (`reapeaks`, `pkf`, `sfk`, `ewc2`, `wov`),
thumbnail and index caches (`thumbdata*`, `imgcache`, `indexarrays`,
`indexpositions`, `bridgecachet`, `cache-3`, `little`, `objectcache`,
`prmdc`, `exd`, `heu`, `ytf`, `nov`, `gid`), and a few installer and build
intermediates (`steamstart`, `glh`, `id3tag`, `lai`); the names `.DS_Store`,
`.localized`, `Thumbs.db`, `thumbs.db`, `ehthumbs.db`, `ehthumbs_vista.db`,
`desktop.ini` and `.BridgeCacheT`; and the patterns `.thumbdata*` and
`imgcache.*`.

Some unsafe extensions, and why: `lock` (`Cargo.lock`, `yarn.lock`),
`db-wal` and `db-shm` (SQLite: deleting them loses committed data), `log`
(LevelDB keeps its write-ahead log in `.log` files), `bak`, `old` and `wbk`
(the only copy of a previous version), `sav` (game saves, SPSS data), `hex`
(firmware), `lic` (licences), `edb` (Exchange mailboxes), `dia` (Dia
diagrams), `swo` and `swn` (Vim swap files holding unsaved edits), `dmp`
(crash dumps, and Oracle Data Pump exports).

## How a removal works, and what it guarantees

1. **Check.** The whole tree is walked and nothing is changed. Every regular
   file must be junk by name; every directory is entered (or, without
   `--recursive`, refused); anything else is refused. The refusals that can
   be predicted are predicted here — a directory this process may not
   modify, the macOS immutable and append-only flags, a sticky directory
   owned by someone else, a mount point — so that if anything is refused,
   **nothing has been removed**, and the error names the first offending
   entry (entries are taken depth first, in bytewise order).
2. **Remove.** The tree is walked again and every entry is checked again at
   the moment it is removed: only a regular file that is junk by name is
   unlinked, and directories are removed with `rmdir`, which refuses a
   directory that is not empty. Junk that appears meanwhile (Finder writing
   a `.DS_Store` while the removal runs) is removed after a bounded
   relisting; anything else stops the removal.

The invariant is that **nothing that is not junk is ever removed** — even if
the tree changes during the removal. On Unix every operation is made
relative to an open directory handle and never follows a symbolic link
(`openat`, `fstatat`, `unlinkat` with `O_NOFOLLOW`, the technique the Rust
standard library adopted after CVE-2022-21658), so replacing a directory
with a link in mid-removal cannot redirect the removal outside the tree.

A tree that does not change is removed all or nothing. What no program can
promise on a live file system is all-or-nothing in the face of *changes*:
if the tree changes, or the system refuses something that could not be
predicted, after removal has begun, some junk may already be gone. That is
reported as `Incomplete` (Rust), `IncompleteRemovalError` (Python) or exit
status 3, with the count of what was removed.

## Platforms

| Platform | Rust crate | Python package |
|----------|------------|----------------|
| macOS    | tested (Apple silicon) | tested on Python 3.11, 3.12, 3.13 and 3.14 |
| Linux    | compiles and passes Clippy for `x86_64-unknown-linux-gnu`; not run here | the same code paths as macOS; not run here |
| Windows  | compiles and passes Clippy for `x86_64-pc-windows-msvc` (path-based backend); not run here | path-based backend; not run here |

Linux, Windows and Android (GrapheneOS) use the same code as the tested
platform except for the backend details noted under
[Known limitations](#known-limitations); they should be tested on real
systems before they are relied on.

## The data, and how to contribute to it

The canonical data lives in [`data/`](data):

- [`data/extensions.toml`](data/extensions.toml) — `[[entry]]` tables with
  `ext`, `category`, `safe` and `note`;
- [`data/filenames.toml`](data/filenames.toml) — exact names
  (`[[entry]]`, keyed by `name`) and patterns (`[[pattern]]`, keyed by
  `glob`);
- [`data/conformance.toml`](data/conformance.toml) — the behaviour both
  implementations must reproduce: 47 name cases and 12 tree cases.

The schema (version 1) fails closed: every key is required except `note`,
unknown keys are errors, `safe` has no default, and an entry marked
`safe = false` must say why in its `note`. Categories are `temp`, `backup`,
`cache`, `lock`, `crash`, `os-metadata`, `download` and `build-artifact`.
Extensions are lower-case ASCII (`a-z`, `0-9`, `-`, `_`); patterns use only
`*`, need at least two other characters, and reserve `?`, `[` and `]`.

To add or change a rule:

1. Research **every** common meaning of the name, not only the junk one, and
   decide `safe` by the policy above; when in doubt, `safe = false`.
2. Add the entry with a one-line note naming the program behind it and, if
   it is unsafe, the reason. Add a conformance case if it changes how names
   are decided.
3. Run `scripts/sync-data`, which validates the data with the Rust build
   script, copies it into the Python package, and validates it again there.
4. Run `make check`.

The research behind the 150 extensions — the meanings found, the evidence
and the confidence of each — is kept in `.agent/notes/extension-research`,
with the script that assembles `extensions.toml` from it and the decisions
taken in review.

## Development

Requirements: Rust 1.89 or later, Python 3.11 or later, and for coverage
`cargo-llvm-cov`. Install the Python package with its tools:
`python3 -m pip install -e 'python[dev]'`.

| Target                 | What it does |
|------------------------|--------------|
| `make check`           | every gate below, in order; what a release must pass |
| `make test`            | both test suites (Rust: 121 tests; Python: 281) |
| `make coverage`        | coverage of both (Rust: 99.2% of lines; Python: 100% of statements and branches) |
| `make lint`            | Clippy (pedantic, warnings as errors, with and without the `cli` feature), ruff, mypy (strict) |
| `make fmt` / `fmt-check` | rustfmt and ruff format |
| `make doc`             | the Rust documentation, private items included, warnings as errors |
| `make data` / `check-data` | `scripts/sync-data`, or its `--check` |
| `make publish-check`   | `cargo publish --dry-run` |

Pass `PYTHON=/path/to/python3` to use a particular interpreter. The only
Rust lines the tests cannot reach are the three fallbacks for file types no
ordinary user can create (union-mount whiteouts).

## Departures from the original brief

The project was built from a brief that several defects would have stopped
at its own acceptance criteria. Each departure, and why:

| Brief | This project | Why |
|-------|--------------|-----|
| MIT licence | GPL-3.0-or-later | The owner's standing licence for all projects. |
| Crate in a `rust/` workspace member, data read with `include_str!("../../data/…")` | Crate at the repository root | `cargo publish` cannot package files outside the crate; with the crate at the root, `data/` publishes as is. |
| Data parsed at run time into a `LazyLock` | Validated and compiled into static tables by `build.rs` | Invalid data becomes a build error; nothing is parsed at run time; `toml` and `serde` are build dependencies only. |
| `_data.py` reads `../../../../data` | The package ships byte-identical copies, kept by `scripts/sync-data` and checked by SHA-512 | An installed wheel has no such folder. |
| Python 3.9 or later, `tomli` fallback | Python 3.11 or later, no dependencies | 3.9 and 3.10 are past their end of life; 3.11 brings `tomllib`. |
| `safe` defaults to true; samples mark `bak` and `log` safe | `safe` is required; conservative policy | A default of "safe" fails open; `.log` and `.bak` hold data that exists nowhere else. |
| Exact-name sets only | Exact names, and `*` patterns | The brief's own list holds patterns (`~$*`, `.nfs*`, `.#*`). |
| Sample code follows symbolic links | Links are never followed | The brief's edge-case table requires it. |
| Validate, then delete the tree | Validate, then remove re-checking every entry; directory handles on Unix | Deleting the tree after validating would delete files that appeared in between. |
| "All or nothing" | Nothing but junk is ever removed; all or nothing for a tree that does not change; `Incomplete` otherwise | Strict all-or-nothing is impossible on a live file system; the error says what happened. |
| `scripts/sync-data.sh` (bash) validating only | `scripts/sync-data` (POSIX sh) that copies and validates | The project's script standards; a script named "sync" should sync. |
| Three exit statuses for `remove-empty-dir` | Four (3: stopped part-way) | Callers must be able to tell a partial removal from a refusal. |
| — | `--explain`, `--dry-run`, `check_removable`, `classify`, locale-aware counts | To explain refusals, preview removals and follow the project's formatting rules. |

## Known limitations

- **Races.** The invariant (nothing but junk is removed) holds under
  concurrent changes; all-or-nothing does not (see above).
- **Predictions are best effort.** The Linux immutable attribute
  (`chattr +i`) is invisible to `stat`, so a removal meeting it stops with
  `Incomplete` rather than being refused up front. Windows read-only
  directories, and other refusals that cannot be seen beforehand, behave
  the same way.
- **The portable backend** (Windows, and any platform without the Unix
  `*at` calls) works by path: it checks every entry before removing it, but
  cannot rule out a directory *above* an entry being swapped for a link
  between the check and the removal.
- **Names only.** File contents are never examined, by design; an unusual
  file that happens to carry a safe name (`notes.tmp`) is treated as junk.
- **Depth.** Each level of a tree being removed holds one open directory
  handle; a tree deeper than the process's limit on open files fails in the
  check, before anything is removed.
- **No continuous integration yet**: the hosting service of the repository
  is not decided, so no CI badge is shown; `make check` is the gate to run
  in whichever CI is chosen.

## Licence

Copyright © 2026 Xanagobe Development Operations. Written by Chris Morrison.

This program is free software: you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your option)
any later version. It is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
FITNESS FOR A PARTICULAR PURPOSE. See [`LICENSE`](LICENSE) for the full text.
