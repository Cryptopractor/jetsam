# jetsam / junk-cleaner

**Detect junk and temporary files by name, and remove directory trees that
contain nothing else — without ever deleting anything that is not junk.**

[![crates.io](https://img.shields.io/crates/v/jetsam.svg)](https://crates.io/crates/jetsam)
[![docs.rs](https://img.shields.io/docsrs/jetsam)](https://docs.rs/jetsam)
[![PyPI](https://img.shields.io/pypi/v/junk-cleaner.svg)](https://pypi.org/project/junk-cleaner/)
[![Licence: GPL-3.0-or-later](https://img.shields.io/badge/licence-GPL--3.0--or--later-blue.svg)](LICENSE)

This repository holds two libraries that share one canonical, reviewed data
source of junk extensions, file names, folder names and name patterns:

- **`jetsam`**, a Rust crate: a library and two command-line programs,
  `is-junk-file` and `remove-empty-dir`;
- **`junk-cleaner`**, a Python package (Python 3.11 or later, no
  dependencies).

Both expose the same operations — chiefly `is_junk_file(path)` and
`remove_empty_dir(path, recursive)` — and both pass the same conformance
tests, so they give the same answer, down to which offending entry a refused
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
8. [The Script Authoring Standards](#the-script-authoring-standards)
9. [Architecture](#architecture)
10. [The data, and how to contribute to it](#the-data-and-how-to-contribute-to-it)
11. [Platforms](#platforms)
12. [Development](#development)
13. [Changes](#changes)
14. [Departures from the original brief](#departures-from-the-original-brief)
15. [Known limitations](#known-limitations)
16. [Licence](#licence)

---

## What it is for

Folders that look empty often are not. Finder leaves a `.DS_Store`, Windows
Explorer a `Thumbs.db`, KDE's Dolphin a `.directory`, a Synology NAS an
`@eaDir` folder of thumbnails, and macOS sprinkles `._NAME` files over every
USB stick. `remove-empty-dir` removes such a folder — or a whole tree of them
— when everything in it is junk, and refuses, naming the culprit, when
anything is not.

The hard part is deciding what junk is. A name is all there is to go on,
and names are ambiguous: `.lock` is a stale lock file *and* `Cargo.lock`;
`.log` is a log *and* LevelDB's write-ahead log inside every Chrome profile;
`.sav` is a game save *and* an SPSS data set; `.hex` is a hex dump *and*
firmware. Each of the 150 extensions was researched for **every** common
meaning, with the evidence recorded, and a rule is marked safe only when no
common meaning holds data that exists nowhere else (see
[What "safe" means](#what-safe-means)).

## Quick start

### Rust

```toml
# Cargo.toml
[dependencies]
jetsam = "0.2"
# Or, for the library alone, without the command-line programs and clap:
# jetsam = { version = "0.2", default-features = false }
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
with 1 if it is not, and reports an error and exits with 2 if `PATH` does
not exist, is not a regular file (a directory, a symbolic link, a device…)
or cannot be examined. `--explain` adds the rule that decided, its category,
whether it is safe and why.

```console
$ is-junk-file report.tmp
true
$ is-junk-file --explain Cargo.lock
false
extension "lock", lock, not safe to delete: Lock or marker file (Firefox parent.lock, Minecraft session.lock); also Cargo.lock, yarn.lock, Gemfile.lock, composer.lock and poetry.lock, which are source files.
$ is-junk-file --explain USB/._holiday.jpg        # while USB/holiday.jpg exists
false
pattern "._*", os-metadata, kept while the file it accompanies is there and is not junk: AppleDouble file that macOS writes on volumes without extended attributes: ._NAME holds the extended attributes and resource fork of NAME, so it is junk only once NAME is gone or is junk itself.
$ is-junk-file USB/._holiday.jpg                  # after holiday.jpg is deleted
true
$ is-junk-file Holiday
is-junk-file: error: not a regular file: 'Holiday' is a directory
```

### `remove-empty-dir [--recursive] [--dry-run] PATH`

Removes the directory `PATH` if it holds nothing but junk. With
`-r`/`--recursive` it removes the whole tree if every directory in it holds
only junk; without it, any ordinary subdirectory (even an empty one) blocks
the removal. Junk folders such as `@eaDir` are removed whole either way.
`-n`/`--dry-run` checks and reports, and removes nothing.

```console
$ remove-empty-dir Holiday
remove-empty-dir: not removed: found non-junk entry 'Holiday/raw': it is a subdirectory, and the removal is not recursive
$ remove-empty-dir --dry-run --recursive Holiday
would remove 2 directories, 3 files
$ remove-empty-dir -r Holiday
removed 2 directories, 3 files
$ remove-empty-dir NAS                            # .directory and an @eaDir folder
removed 3 directories, 2 files
$ remove-empty-dir -r old-project
remove-empty-dir: not removed: found non-junk entry 'old-project/build.log': extension "log" lists it as temp, but not as safe to delete: Plain-text log written by operating systems, servers, installers and applications; a diagnostic and audit record that exists nowhere else.
$ remove-empty-dir -r Volume
remove-empty-dir: not removed: found non-junk entry 'Volume/.Trashes': directory name ".Trashes" lists it as os-metadata, but not as safe to delete: Per-volume Trash folder of macOS; it holds files that people have moved to the Trash and may still restore.
```

| Exit status | `is-junk-file`                                         | `remove-empty-dir`                                                     |
|-------------|--------------------------------------------------------|------------------------------------------------------------------------|
| 0           | the file is junk                                       | removed (with `--dry-run`: would be removed)                           |
| 1           | the file is not junk                                   | refused: the tree holds something that is not junk; nothing removed    |
| 2           | not found, not a regular file, I/O error, usage error  | not found, not a directory, I/O or permission error, usage error; nothing removed |
| 3           | —                                                      | the removal began and stopped part-way; only junk was removed          |

## The libraries

| Rust (`jetsam`)                                              | Python (`junk_cleaner`)                                     | Purpose |
|--------------------------------------------------------------|-------------------------------------------------------------|---------|
| `is_junk_file(path) -> bool`                                 | `is_junk_file(path) -> bool`                                | The brief's question; any failure answers `false`. |
| `classify(path) -> Result<NameVerdict>`                      | `classify(path) -> NameVerdict`                             | The same, telling "not found", "not a regular file" and I/O errors apart, with the deciding rule; companions resolved against the file beside them. |
| `classify_name(name)`, `is_junk_name(name)`                  | `classify_name(name)`, `is_junk_name(name)`                 | Decide a file name alone, without touching the file system. |
| `classify_directory_name(name)`                              | `classify_directory_name(name)`                             | Decide a folder name alone (junk, unsafe or unlisted). |
| `remove_empty_dir(path, recursive) -> Result<RemoveOutcome>` | `remove_empty_dir(path, recursive=False) -> RemoveOutcome`  | Remove a tree of junk. |
| `check_removable(path, recursive)`                           | `check_removable(path, recursive=False)`                    | What `remove_empty_dir` would remove; changes nothing. |
| `data::{extensions, filenames, directories, patterns}`, `data::{find_extension, find_filename, find_directory}` | the same functions at the top level | The rules themselves (`Rule`: kind, key, category, safe, companion, note). |

A verdict is `Junk`, `Unsafe`, `Companion` or `Unlisted` (Rust: the
`NameVerdict` enum, each with its rule; Python: `NameVerdict.verdict` and
`NameVerdict.rule`). `Companion` from a name alone means "it depends on the
file it accompanies"; from `classify`, which has looked, it means that file
is still there and is not junk.

Errors: Rust's `JetsamError` has the variants `NotFound`, `NotADirectory`,
`NotAFile`, `ContainsNonJunk { path, reason }`, `Io { path, source }` and
`Incomplete { removed, source }`. Python raises `PathNotFoundError` (also a
`FileNotFoundError`), `NotADirectoryError` (also the built-in of that name),
`NotAFileError`, `ContainsNonJunkError` (with `path`, `entry_name`,
`reason`, `rule`, `kind`), `JunkCleanerIOError` (also an `OSError`),
`IncompleteRemovalError` (with `removed`, and the cause as `__cause__`) and
`DataError`, all subclasses of `JunkCleanerError`.

The full Rust documentation is built with `make doc`; the Python package's
docstrings carry the same, with examples that run as tests.

## How a name is decided

There are four kinds of rule, and a name is only ever compared with the
rules of its own form:

| Kind        | Matches                                     | Comparison                                   | Examples |
|-------------|---------------------------------------------|----------------------------------------------|----------|
| file name   | the whole name of a **regular file**        | exact, case-sensitive                        | `.DS_Store`, `Thumbs.db`, `.directory` |
| pattern     | the whole name of a **regular file**        | `*` stands for any run of characters         | `~$*`, `.thumbdata*`, `._*` (companion) |
| extension   | the text after the last dot of a **regular file**'s name | case-insensitive, ASCII letters only | `tmp`, `crdownload`, `lock` |
| directory   | the whole name of a **directory**           | exact, case-sensitive                        | `@eaDir`, `.AppleDouble`, `.Trashes` |

**A regular file** is compared — as the bytes the operating system stores,
so names that are not valid UTF-8 are classified too — most specific first:

1. the exact **file names**;
2. the **patterns**: if any matching pattern is not safe it decides,
   otherwise the first matching pattern in the data decides;
3. the **extension**, the text after the last dot (so `REPORT.TMP` is junk,
   while no non-ASCII look-alike of a letter ever matches). A name has no
   extension when it has no dot, when its only dot is its first character
   (`.profile`), or when it ends with a dot.

**A directory** is compared with the exact directory names only.

**A companion** is a file whose name is a companion pattern's prefix
followed by the name of another file: the AppleDouble file `._holiday.jpg`
that macOS writes beside `holiday.jpg` on volumes without extended
attributes (FAT, exFAT, SMB, NFS), holding that file's extended attributes
and resource fork. A companion is junk only once the file it accompanies is
**gone**, or is **junk itself** (a junk file, or a junk folder); while that
file is there and is not junk, the companion is kept, because deleting it
would lose the file's metadata.

**Forms never cross**: a regular file called `@eaDir` is not the junk folder
`@eaDir`, a folder called `.DS_Store` is not the junk file, and a symbolic
link is never junk whatever its name — nor are pipes, sockets or devices.

## What "safe" means

> A rule is safe only if deleting a match, while the program that created
> it is not running, can neither destroy data that exists nowhere else nor
> stop any program from working — **and** no widely used program gives the
> same name to things that would fail that test.

Temporary and scratch files, caches, thumbnails, automatically rebuilt
indexes, view-state metadata, compiler intermediates and incomplete
downloads qualify. Backups, logs, crash dumps, lock and owner files, swap
and auto-recovery files, write-ahead logs, registry and system databases,
and anything with a common user-content meaning do not; they stay in the
data, marked unsafe, with the reason in their note, so that every refusal
can explain itself.

| Rules            | Total | Safe | Not safe |
|------------------|------:|-----:|---------:|
| Extensions       | 150   | 34   | 116      |
| File names       | 18    | 9    | 9        |
| Directory names  | 6     | 2    | 4        |
| Patterns         | 11    | 3    | 8        |

The safe ones:

- **extensions**: `tmp`, `temp`; the incomplete downloads `crdownload`,
  `download`, `partial`, `adadownload`, `dtapart`, `mxdl`; audio peak and
  waveform caches `reapeaks`, `pkf`, `sfk`, `ewc2`, `wov`; thumbnail and
  index caches `thumbdata`, `thumbdata3`, `thumbdata4`, `thumbdata5`,
  `imgcache`, `indexarrays`, `indexpositions`, `bridgecachet`, `cache-3`,
  `little`, `objectcache`, `prmdc`, `exd`, `heu`, `ytf`, `nov`, `gid`; and a
  few installer and build intermediates, `steamstart`, `glh`, `id3tag`,
  `lai`;
- **file names**: `.DS_Store`, `.localized`, `.directory`, `Thumbs.db`,
  `thumbs.db`, `ehthumbs.db`, `ehthumbs_vista.db`, `desktop.ini` and
  `.BridgeCacheT`;
- **directory names**: `.AppleDouble` and `@eaDir`;
- **patterns**: `._*` (companion), `.thumbdata*` and `imgcache.*`.

Some unsafe ones, and why: the extensions `lock` (`Cargo.lock`,
`yarn.lock`), `db-wal` and `db-shm` (SQLite: deleting them loses committed
data), `log` (LevelDB keeps its write-ahead log in `.log` files), `bak`,
`old` and `wbk` (the only copy of a previous version), `sav` (game saves,
SPSS data), `hex` (firmware), `lic` (licences), `edb` (Exchange mailboxes),
`dia` (Dia diagrams), `swo` and `swn` (Vim swap files holding unsaved
edits), `dmp` (crash dumps, and Oracle Data Pump exports); the folders
`.Trashes` (the trashed files of a volume), `.Spotlight-V100`, `.fseventsd`
and `.vol`; the patterns `~$*` and `.~lock.*` (Office and LibreOffice lock
files) and the Vim swap patterns.

## How a removal works, and what it guarantees

1. **Check.** The whole tree is walked and nothing is changed. Every entry
   must be junk:
   - a regular file whose name is junk, or a companion, which is junk
     during a removal whatever happens to the file it accompanies (that file
     is either gone, or is in the same folder, where it must itself pass the
     check or the whole removal is refused);
   - a junk folder (`@eaDir`, `.AppleDouble`), which is entered and removed
     whole, whatever its entries are called, with or without `--recursive`;
   - with `--recursive`, any other folder, which is entered and judged entry
     by entry; without it, such a folder is refused.

   Anything else is refused: a file that is not junk, a folder listed as
   unsafe (`.Trashes`), a symbolic link, a special file, a mount point. The
   refusals that can be predicted are predicted here too — a directory this
   process may not modify, the macOS immutable and append-only flags, a
   sticky directory owned by someone else — so that if anything is refused,
   **nothing has been removed**, and the error names the first offending
   entry (entries are taken depth first, in bytewise order).
2. **Remove.** The tree is walked again and every entry is checked again at
   the moment it is removed: only junk is unlinked, and directories are
   removed with `rmdir`, which refuses a directory that is not empty. Junk
   that appears meanwhile (Finder writing a `.DS_Store` while the removal
   runs) is removed after a bounded relisting; anything else stops the
   removal.

Two rules apply to the target itself. A junk folder named as the target is
judged entry by entry like any other: `.AppleDouble` describes the files
beside it, which may still exist. A folder listed as unsafe is refused even
as the target.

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

## The Script Authoring Standards

The *Script Authoring Standards* of Xanagobe Development Operations,
version 3.0, list on page 7 what the system writes into a folder by itself,
which does not keep a folder from being empty. Every name of that table is
in the data:

| Name of the table   | Kind   | In jetsam                                                   |
|---------------------|--------|-------------------------------------------------------------|
| `.DS_Store`         | File   | file name, safe                                             |
| `.directory`        | File   | file name, safe                                             |
| `Thumbs.db`         | File   | file name, safe                                             |
| `ehthumbs.db`       | File   | file name, safe                                             |
| `ehthumbs_vista.db` | File   | file name, safe                                             |
| `._<name>`          | File   | companion pattern `._*`, safe once `<name>` is gone or junk |
| `.AppleDouble`      | Folder | directory name, safe: removed whole                         |
| `@eaDir`            | Folder | directory name, safe: removed whole                         |

As the standards require, nothing of those names counts in any other form —
a link, or a file named like a folder — and a companion counts only once
its own file is gone (or, in jetsam, is junk itself, which deleting its
companion with it cannot harm).

Page 6 of the standards also names files that must **not** count:
`<name>~`, `.<name>.swp`, logs such as `npm-debug.log`, `Icon` followed by a
carriage return, `desktop.ini` and `.LSOverride`, `.Trashes` and
`.Spotlight-V100`, and the folder `__MACOSX`. jetsam agrees on all of them
but two, **by decision of the project owner** (only the page 7 names were to
be added):

- **`desktop.ini` is safe in jetsam**, as in the original brief, where the
  standards would keep it as a setting a person chose for a folder;
- **`__MACOSX` has no rule.** Its files are companions of the files that an
  archive unpacked into the folder *above* it, so judged against their
  neighbours inside `__MACOSX` they look orphaned: a `__MACOSX` folder whose
  companions accompany nothing beside them is removed. Removing a tree that
  also holds the unpacked files is refused anyway (those files are not
  junk), but `remove-empty-dir -r unpacked/__MACOSX` on its own removes it.
  A conformance case records this behaviour; adding `__MACOSX` as an unsafe
  folder rule would change it.

The others are unlisted (and so never junk) or listed as unsafe already.

## Architecture

### Repository layout

```
jetsam/
├── Cargo.toml, Cargo.lock    the crate (at the root, so data/ publishes with it)
├── build.rs                  validates data/ and compiles it into static tables
├── src/
│   ├── lib.rs                crate root and public interface
│   ├── schema.rs             the data schema: parser, validator, code generator
│   │                         (compiled into build.rs and into the unit tests)
│   ├── data.rs               the rule types and the generated tables
│   ├── is_junk.rs            classification of names and files; companions
│   ├── error.rs              JetsamError and NonJunkReason
│   ├── remove_empty.rs       remove_empty_dir, check_removable, RemoveOutcome
│   ├── remove_empty/
│   │   ├── walk.rs           the two-phase algorithm, written once
│   │   ├── backend.rs        the Backend trait and the prediction of refusals
│   │   ├── fd.rs             Unix backend: directory handles (rustix)
│   │   ├── portable.rs       portable backend: paths (std)
│   │   └── tests.rs          fault-injection tests against both backends
│   ├── cli.rs                shared support of the two programs (hidden)
│   └── bin/                  is-junk-file.rs, remove-empty-dir.rs
├── tests/                    Rust integration, CLI and conformance tests
├── data/
│   ├── extensions.toml       the canonical extensions
│   ├── filenames.toml        the canonical file names, folder names, patterns
│   └── conformance.toml      the behaviour both implementations must show
├── python/
│   ├── pyproject.toml, MANIFEST.in, README.md, LICENSE
│   ├── src/junk_cleaner/     the package (with data/, a copy of ../../data)
│   └── tests/                pytest suite (with conformance.toml, a copy)
├── scripts/sync-data         copies data/ into the package and validates both
├── Makefile                  the quality gates
└── .agent/                   research notes and helper scripts of the agents
```

### Data flow

```
                       data/extensions.toml  data/filenames.toml  data/conformance.toml
                                 │                    │                     │
            ┌────────────────────┴───────┬────────────┘                     │
            ▼                            ▼                                  │
   build.rs + src/schema.rs     scripts/sync-data ── SHA-512 copies ──┐     │
   (validate, generate code)             │                            ▼     ▼
            │                            ▼                 python/tests/conformance.toml
            ▼               python/src/junk_cleaner/data/*.toml       │
   static tables in the crate            │                            │
            │                  junk_cleaner._data (validate at import)│
            ▼                            ▼                            ▼
   jetsam: classify, remove  ◄── same results ──►  junk_cleaner: classify, remove
            ▲                                                   ▲
            └────────── tests/conformance.rs ── one specification ── test_conformance.py
```

The data is validated twice, by two independent implementations of one
schema, and both must accept it: the Rust build fails on any defect, naming
the entry, and the Python package refuses to import. The conformance file
then holds both implementations to the same observable behaviour: 56 file
names, 10 folder names, 10 files beside their neighbours and 24 whole trees.

## The data, and how to contribute to it

The data files use **schema version 2**, which fails closed: every key is
required except `note`, unknown keys are errors, `safe` has no default, and
an entry marked `safe = false` must say why in its `note`.

- `data/extensions.toml` — `[[entry]]` tables with `ext`, `category`,
  `safe` and `note`;
- `data/filenames.toml` — exact file names (`[[entry]]`, keyed by `name`),
  exact folder names (`[[directory]]`, keyed by `name`) and patterns
  (`[[pattern]]`, keyed by `glob`, with the required `companion`).

Categories are `temp`, `backup`, `cache`, `lock`, `crash`, `os-metadata`,
`download` and `build-artifact`. Extensions are lower-case ASCII (`a-z`,
`0-9`, `-`, `_`); patterns use only `*`, need at least two other characters,
and reserve `?`, `[` and `]`; a companion pattern is a prefix followed by a
single final `*`.

To add or change a rule:

1. Research **every** common meaning of the name, not only the junk one, and
   decide `safe` by the policy above; when in doubt, `safe = false`.
2. Add the entry with a one-line note naming the program behind it and, if
   it is unsafe, the reason. Add a conformance case if it changes how names
   are decided.
3. Run `scripts/sync-data`, which validates the data with the Rust build
   script before copying anything into the Python package, and validates it
   again there.
4. Run `make check`.

The research behind the 150 extensions — the meanings found, the evidence
and the confidence of each — is kept in `.agent/notes/extension-research`,
with the script that assembles `extensions.toml` from it and the decisions
taken in review.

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

## Development

Requirements: Rust 1.89 or later, Python 3.11 or later, and for coverage
`cargo-llvm-cov`. Install the Python package with its tools:
`python3 -m pip install -e 'python[dev]'`.

| Target                     | What it does |
|----------------------------|--------------|
| `make check`               | every gate below, in order; what a release must pass |
| `make test`                | both test suites (Rust: 139 tests; Python: 370) |
| `make coverage`            | coverage of both (Rust: 99.2% of lines; Python: 100% of statements and branches) |
| `make lint`                | Clippy (pedantic, warnings as errors, with and without the `cli` feature), ruff, mypy (strict) |
| `make fmt` / `fmt-check`   | rustfmt and ruff format |
| `make doc`                 | the Rust documentation, private items included, warnings as errors |
| `make data` / `check-data` | `scripts/sync-data`, or its `--check` |
| `make publish-check`       | `cargo publish --dry-run`, in its own target directory |

Pass `PYTHON=/path/to/python3` to use a particular interpreter.

Documentation is complete by construction: Rust's `missing_docs` and
Clippy's `missing_docs_in_private_items` reject any undocumented item, and
`python/tests/test_documentation.py` rejects any Python module, class,
function or method without a docstring, private and nested ones included.

The four Rust lines that coverage reports as missed are two fallbacks for
file kinds that no ordinary user can create (union-mount whiteouts); the
branch for a companion whose neighbouring file cannot be examined, which a
real file system cannot produce while the companion itself can be read (the
Python suite stages that case by substituting `os.lstat`); and the closing
brace of an `if` whose body ends in `return`, which llvm-cov counts as a
line of its own although no code runs there.

`make publish-check` verifies the package in `target/publish-check`. With
the shared `target/`, Cargo 1.100 recorded the packaged copy's sources as
the inputs of the build script (the two compilations have the same unit),
after which the development build no longer noticed changes to
`src/schema.rs`.

## Changes

### 0.2.0 (30th November 2026)

- Every name of the page 7 table of the Script Authoring Standards v3.0:
  `.directory` (file), `.AppleDouble` and `@eaDir` (folders, removed whole),
  `._<name>` (companion pattern).
- Directory rules: junk folders are removed whole; unsafe folders stop a
  removal, even as its target. `.fseventsd`, `.Spotlight-V100`, `.Trashes`
  and `.vol` became folder rules.
- Companion patterns, resolved against the file they accompany.
- Data schema version 2 (version 1 is refused). New API:
  `classify_directory_name`, `directories`, `find_directory`,
  `NameVerdict::Companion`, `RuleKind::Directory`.
- Comments and documentation throughout; Python docstrings enforced by a
  test.
- `sync-data` 1.1.0 reports folder rules; `make publish-check` verifies in
  its own target directory.

### 0.1.0 (30th November 2026)

The first release: the two libraries, the two programs, the conservative
safety data (150 extensions, 21 file names, 10 patterns), the two-phase
removal and the shared conformance tests. Never published.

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
| Exact-name sets only | Exact file names, folder names, and `*` patterns with companions | The brief's own list holds patterns (`~$*`, `.nfs*`, `.#*`) and folders (`.Trashes`). |
| Sample code follows symbolic links | Links are never followed | The brief's edge-case table requires it. |
| Validate, then delete the tree | Validate, then remove re-checking every entry; directory handles on Unix | Deleting the tree after validating would delete files that appeared in between. |
| "All or nothing" | Nothing but junk is ever removed; all or nothing for a tree that does not change; `Incomplete` otherwise | Strict all-or-nothing is impossible on a live file system; the error says what happened. |
| `scripts/sync-data.sh` (bash) validating only | `scripts/sync-data` (POSIX sh) that validates, then copies | The project's script standards; a script named "sync" should sync. |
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
  file that happens to carry a safe name (`notes.tmp`) is treated as junk,
  and everything inside a junk folder is treated as junk.
- **`__MACOSX`** — see [The Script Authoring Standards](#the-script-authoring-standards).
- **Depth.** Each level of a tree being removed holds one open directory
  handle; a tree deeper than the process's limit on open files fails in the
  check, before anything is removed.
- **No continuous integration yet**: no CI badge is shown until the
  repository has a host; `make check` is the gate to run in whichever CI is
  chosen.

## Licence

Copyright © 2026 Xanagobe Development Operations. Written by Chris Morrison.

This program is free software: you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your option)
any later version. It is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
FITNESS FOR A PARTICULAR PURPOSE. See [`LICENSE`](LICENSE) for the full text.
