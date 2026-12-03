# jetsam / junk-cleaner

**Detect junk and temporary files by name, and remove directory trees that
contain nothing else — without ever deleting anything that is not junk.**

[![Tests](https://github.com/xanagobe/jetsam/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/xanagobe/jetsam/actions/workflows/tests.yml)
[![crates.io](https://img.shields.io/crates/v/jetsam.svg)](https://crates.io/crates/jetsam)
[![docs.rs](https://img.shields.io/docsrs/jetsam)](https://docs.rs/jetsam)
[![PyPI](https://img.shields.io/pypi/v/junk-cleaner.svg)](https://pypi.org/project/junk-cleaner/)
[![Licence: GPL-3.0-or-later](https://img.shields.io/badge/licence-GPL--3.0--or--later-blue.svg)](LICENSE)

This repository holds two libraries that share one canonical, reviewed data
source of junk extensions, file names, folder names and name patterns:

- **`jetsam`**, a Rust crate: a library and three command-line programs,
  `is-junk-file`, `remove-empty-dir` and `clean-dir`;
- **`junk-cleaner`**, a Python package (Python 3.11 or later, no
  dependencies).

Both expose the same operations — chiefly `is_junk_file`, which asks
whether a file is junk, `remove_empty_dir`, which removes a directory tree
that holds nothing but junk, and `clean_dir`, which removes the junk files
of a tree and keeps everything else, every folder included — and both pass
the same conformance tests, so they give the same answer, down to which
offending entry a refused removal names first and the order in which a
cleaning removes its files.

> The crates.io, docs.rs and PyPI badges show the latest release published
> there (0.3.0 and 0.3.1 are, in both registries). The Tests badge shows the
> pipeline of the `main` branch on GitHub.

---

## Contents

1. [What it is for](#what-it-is-for)
2. [Quick start](#quick-start)
3. [The command-line programs](#the-command-line-programs)
4. [The libraries](#the-libraries)
5. [How a name is decided](#how-a-name-is-decided)
6. [What "safe" means](#what-safe-means)
7. [How a removal works, and what it guarantees](#how-a-removal-works-and-what-it-guarantees)
8. [How a cleaning works, and why it differs from a removal](#how-a-cleaning-works-and-why-it-differs-from-a-removal)
9. [The hostile review of 30th November 2026](#the-hostile-review-of-30th-november-2026)
10. [What systems write into folders by themselves](#what-systems-write-into-folders-by-themselves)
11. [Architecture](#architecture)
12. [The data, and how to contribute to it](#the-data-and-how-to-contribute-to-it)
13. [Platforms](#platforms)
14. [Development](#development)
15. [Continuous integration](#continuous-integration)
16. [Changes](#changes)
17. [Departures from the original brief](#departures-from-the-original-brief)
18. [Known limitations](#known-limitations)
19. [Supporting jetsam](#supporting-jetsam)
20. [Licence](#licence)

---

## What it is for

Folders that look empty often are not. Finder leaves a `.DS_Store`, Windows
Explorer a `Thumbs.db`, KDE's Dolphin a `.directory`, a Synology NAS an
`@eaDir` folder, Python a `__pycache__`, and macOS sprinkles `._NAME` files
over every USB stick. `remove-empty-dir` removes such a folder — or a whole
tree of them — when everything in it is junk, and refuses, naming the
culprit, when anything is not. `clean-dir` removes the junk files of a
folder, or of a whole tree, and keeps everything else, every folder
included, even an empty one; it carries on past what it cannot remove, and
reports all of it at the end.

The hard part is deciding what junk is. A name is all there is to go on,
and names are ambiguous: `.lock` is a stale lock file *and* `Cargo.lock`;
`.log` is a log *and* LevelDB's write-ahead log inside every Chrome profile;
`.tmp` is a scratch file *and*, after a crash, the only copy of a Word
document; `.glh` is an installer's working file *and* a video that the
Android app Gallery Lock has hidden. Every rule was researched for **every**
common meaning of its name, with the evidence recorded, and a rule is marked
safe only when no common meaning holds data that exists nowhere else (see
[What "safe" means](#what-safe-means)). A hostile review then tried to
prove every safe rule wrong, and the rules it proved wrong are no longer
safe (see [The hostile review](#the-hostile-review-of-30th-november-2026)).

Some of what is not safe is still only a copy: a backup made beside the
file it backs up (`report.bak`), an editor's swap file (`.notes.txt.swo`),
the copy a package manager keeps of a configuration file it replaced
(`nginx.conf.dpkg-old`). Such a rule is marked **overridable**, and the
**unsafe option** (`--unsafe`; `Options::allow_unsafe` in Rust, `unsafe=True`
in Python) counts what only overridable rules match as junk: a person can
decide that those copies are not needed. Beyond those it lets only `.tmp`
files go sooner, after 2 days rather than 30 (see
[Files judged by their age](#files-judged-by-their-age)); it makes nothing
else junk, and never a folder (see [The unsafe option](#the-unsafe-option)).

## Quick start

### Rust

```toml
# Cargo.toml
[dependencies]
jetsam = "0.4"
# Or, for the library alone, without the command-line programs and clap:
# jetsam = { version = "0.4", default-features = false }
```

```rust
use jetsam::{JetsamError, Options, clean_dir, is_junk_file, remove_empty_dir};

// Every function that takes options takes one Options, built with methods.
let plain = Options::new();
let recursive = Options::new().recursive(true);

// True if it exists, is a regular file, and its name is junk.
let junk = is_junk_file("Downloads/setup.exe.crdownload", &plain);
println!("junk: {junk}");

match remove_empty_dir("old-folder", &recursive) {
    Ok(removed) => println!("removed {removed}"), // e.g. "removed 2 directories, 3 files"
    Err(JetsamError::ContainsNonJunk { path, reason }) => {
        eprintln!("kept: {} ({reason})", path.display());
    }
    Err(other) => eprintln!("error: {other}"),
}

// The junk files of a tree, and nothing else: every folder stays.
match clean_dir("project", &recursive) {
    Ok(cleaned) => println!("removed {cleaned}"), // e.g. "removed 3 files"
    Err(JetsamError::IncompleteClean { cleaned, failures }) => {
        eprintln!("removed {cleaned}, but {} failed:", failures.len());
        for failure in &failures {
            eprintln!("  {failure}");
        }
    }
    Err(other) => eprintln!("error: {other}"),
}
```

The command-line programs: `cargo install jetsam`, or `cargo install --path .`
from this repository.

### Python

```console
$ pip install junk-cleaner
$ pip install -e 'python[dev]'        # from this repository, with the test tools
```

```python
from junk_cleaner import (
    ContainsNonJunkError,
    IncompleteCleanError,
    clean_dir,
    is_junk_file,
    remove_empty_dir,
)

is_junk_file("Downloads/setup.exe.crdownload")   # True if it is a regular file
is_junk_file("report.bak", unsafe=True)           # True: an overridable backup

try:
    removed = remove_empty_dir("old-folder", recursive=True)
    print(f"removed {removed}")                   # e.g. "removed 2 directories, 3 files"
except ContainsNonJunkError as error:
    print(f"kept: {error.path} ({error.reason})")

try:
    cleaned = clean_dir("project", recursive=True)
    print(f"removed {cleaned}")                   # e.g. "removed 3 files"
except IncompleteCleanError as error:
    print(f"removed {error.cleaned}, but {len(error.failures)} failed")
```

The options of the Python functions are keyword arguments (`unsafe` only
by keyword), so no Python call of 0.3 breaks; but what is deleted by
default changes (see [Changes](#changes)), in both libraries.

## The command-line programs

The three programs answer `-h` (a summary) and `--help` (in full: what
counts as junk, what stops a removal or what a cleaning keeps, and the exit
statuses), each with the version and licence, and `-v`/`--version`
(version, licence and warranty disclaimer). Each takes `--unsafe`, which
counts the files that only overridable unsafe rules match as junk (see
[The unsafe option](#the-unsafe-option)), and judges `.tmp` files by their
age (see [Files judged by their age](#files-judged-by-their-age)).

Counts are printed with the singular or plural each needs, grouped as the
Unicode CLDR 48 says for the numeric locale (`LC_ALL`, `LC_NUMERIC`,
`LANG`): `1,234 files` in British English, `1.234 files` in German, a narrow
no-break space between the groups in French, `1,23,456` in Indian English,
and `1234 files` but `12.345 files` in Spanish, which leaves four-digit
numbers ungrouped. The separator is written as it is only when the
character-type locale (`LC_ALL`, `LC_CTYPE`, `LANG`) is UTF-8; otherwise an
ASCII character stands in for it (a plain space for a no-break space). A
locale name without a codeset (`fr_FR`) counts as UTF-8 only on macOS,
Android and musl.

### `is-junk-file [--explain] [--unsafe] PATH`

Prints `true` and exits with 0 if the file is junk, prints `false` and exits
with 1 if it is not, and reports an error and exits with 2 if `PATH` does
not exist, is not a regular file (a directory, a symbolic link, a device…)
or cannot be examined. `--explain` adds the rule that decided, its category,
what the verdict means (safe to delete, not safe to delete, safe to delete
only with `--unsafe`, or kept until a condition is met) and why; on
Windows, for a file on the system's list of files to rename or delete at
the next restart, which no rule decides, it says "kept until the next
restart: it is named in the system's list of files to rename or delete at
the next restart"; and on Windows, while that list cannot be read, an
explanation that speaks of `--unsafe` adds "the unsafe option is
suspended: the system's list of files to rename or delete at the next
restart could not be read, so only safe junk goes". The examples were made
on a Mac, with empty files. On every other platform the `.DS_Store` beside
`notes.txt` is plain junk (`true`); and `USB/._holiday.jpg` beside
`holiday.jpg` would be junk too were it an AppleDouble file without a
resource fork that nothing had touched for ten minutes, but an empty file,
as here, cannot be read with certainty and is kept everywhere (see
[The platform rule](#the-platform-rule)).

```console
$ is-junk-file report.temp
true
$ is-junk-file --explain report.tmp                # made a minute ago
false
extension "tmp", temp, not safe to delete until it is older than 30 days (2 days with --unsafe): Temporary file of many programs, and after a crash or power cut often the only copy of the work: Word (~wrd####.tmp), PowerPoint (PPT####.tmp), Acrobat autosave, KeePass (Database.kdbx.tmp) and Subversion (svn-commit.tmp) leave data in .tmp files.
$ is-junk-file report.bak
false
$ is-junk-file --unsafe --explain report.bak
true
extension "bak", backup, not safe to delete, but overridable, so --unsafe counts it as junk: Backup copy made by AutoCAD, Chromium browsers, SQL Server, Act!, VEGAS, Terraria and many others; often the only copy of a previous version or of a whole database.
$ is-junk-file --unsafe --explain .#report.bak
false
pattern ".#*", lock, not safe to delete: Emacs lock (usually a symbolic link) marking a file as being edited; removing it lets two sessions overwrite each other's changes.
$ is-junk-file --unsafe --explain .notes.txt.un~
false
pattern "*.un~", temp, not safe to delete: Vim persistent-undo file (.NAME.un~ beside NAME, written with :set undofile): the undo history of NAME, not a backup copy; deleting it loses the whole undo history of the file, which exists nowhere else.
$ is-junk-file --unsafe --explain notes.txt~
true
pattern "*.*~", backup, not safe to delete, but overridable, so --unsafe counts it as junk: Editor backup of a file's previous version (NAME~, written by Vim, Emacs, gedit and Kate); it may be the only copy of that version.
$ is-junk-file --explain Cargo.lock
false
extension "lock", lock, not safe to delete: Lock or marker file (Firefox parent.lock, Minecraft session.lock); also Cargo.lock, yarn.lock, Gemfile.lock, composer.lock and poetry.lock, which are source files.
$ is-junk-file --explain USB/._holiday.jpg        # while USB/holiday.jpg exists
false
pattern "._*", os-metadata, kept until the file it accompanies is gone or is junk: AppleDouble file that macOS writes on volumes without extended attributes: ._NAME holds the extended attributes and resource fork of NAME, so it is junk only once NAME is gone or is junk itself.
$ is-junk-file USB/._holiday.jpg                  # after holiday.jpg is deleted
true
$ is-junk-file --explain USB/._report.tmp         # untouched for months, beside a new report.tmp
false
pattern "._*", os-metadata, kept until the file it accompanies is gone or is junk: AppleDouble file that macOS writes on volumes without extended attributes: ._NAME holds the extended attributes and resource fork of NAME, so it is junk only once NAME is gone or is junk itself.
$ is-junk-file --explain USB/._report.tmp         # after report.tmp is deleted
true
extension "tmp", temp, not safe to delete while it is recent, but junk once older than 30 days (2 days with --unsafe), as it is: Temporary file of many programs, and after a crash or power cut often the only copy of the work: Word (~wrd####.tmp), PowerPoint (PPT####.tmp), Acrobat autosave, KeePass (Database.kdbx.tmp) and Subversion (svn-commit.tmp) leave data in .tmp files.
$ is-junk-file --explain Desktop/.DS_Store        # beside notes.txt
false
file name ".DS_Store", os-metadata, kept until everything else in its folder is gone or is junk: macOS Finder metadata about the entries of its folder: icon positions, view settings and Finder comments, which may exist nowhere else; junk once nothing it describes is left beside it.
$ is-junk-file Holiday
is-junk-file: error: not a regular file: 'Holiday' is a directory
```

### `remove-empty-dir [--recursive] [--dry-run] [--unsafe] PATH`

Removes the directory `PATH` if it holds nothing but junk. With
`-r`/`--recursive` it removes the whole tree if every directory in it holds
only junk; without it, any ordinary subdirectory (even an empty one) blocks
the removal. Junk folders such as `__pycache__`, and describer folders such
as `@eaDir` and `.AppleDouble`, met inside the tree, are removed whole
either way, whatever they hold, a folder named like an unsafe one included
(the owner's decision); named as `PATH` itself, such a folder is judged
entry by entry, like any other. `-n`/`--dry-run` checks and reports, and
changes nothing at all, whatever happens to it (interrupted, killed, or cut
off from a network share): the check opens, reads and closes, and never
asks the system to delete, mark or write anything. A tree that the dry run
reports as removable can still stop the removal part-way on Windows, where
only an attempt to delete can learn that a running program has a junk file
loaded (see [Known limitations](#known-limitations)). `--unsafe` lets the
files that only overridable rules match go with the tree, and `.tmp` files
older than 2 days; it never lets a folder listed as unsafe go (one inside a
junk folder goes with that folder, with or without it). A removal stops at
the first failure that its check could not foresee, having removed only
junk; a cleaning, by contrast, carries on (see
[How a cleaning works](#how-a-cleaning-works-and-why-it-differs-from-a-removal)).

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
$ remove-empty-dir Volume/.Trashes/501
remove-empty-dir: not removed: found non-junk entry 'Volume/.Trashes/501': it lies inside a directory listed as not safe to delete (directory name ".Trashes"): Per-volume Trash folder of macOS; it holds files that people have moved to the Trash and may still restore.
$ remove-empty-dir -r base                        # base/.trash holds a .DS_Store
remove-empty-dir: not removed: found non-junk entry 'base/.trash': directory name ".Trash" lists it as os-metadata, but not as safe to delete: Trash folder of macOS (~/.Trash) and of Linux desktops at a volume root; it holds trashed files.
$ remove-empty-dir -r USB                         # the Trash of user 1001 on a stick
remove-empty-dir: not removed: found non-junk entry 'USB/.Trash-1001': directory pattern ".Trash-*" lists it as os-metadata, but not as safe to delete: Per-user Trash of Linux desktops on a removable or secondary volume, named .Trash-<user number> ($topdir/.Trash-$uid); it holds trashed files that may still be restored.
$ remove-empty-dir build                          # build/__pycache__/.Trashes holds notes.txt
removed 3 directories, 1 file
```

In the last example `build/__pycache__/.Trashes` went, with `notes.txt` in
it, because everything inside a junk folder is junk, whatever it is called;
the same `.Trashes` anywhere else stops the removal, as the examples before
it show.

### `clean-dir [--recursive] [--dry-run] [--unsafe] PATH`

Removes the junk files of the directory `PATH`, and nothing else: **no
directory is ever removed**, `PATH` included, even an empty one. Without
`-r`/`--recursive`, only the entries directly in `PATH` are judged and no
folder is entered, junk folders included; with it, the whole tree below
`PATH`, but for the folders listed as unsafe (never entered, in any ASCII
spelling of their names, unless they lie inside a junk folder), folders on
another file system (never crossed into) and links (never followed). In a
junk folder (`__pycache__`) met below `PATH` every file goes, whatever its
name, and every folder is entered and stays, one named like an unsafe
folder included; a junk folder named as `PATH` itself is judged entry by
entry, like any other. `-n`/`--dry-run` reports what would be removed, and
the failures that can be foreseen, and removes nothing. `--unsafe` adds the
files that only overridable rules match, and `.tmp` files older than 2
days. The program prints each file as it removes it, so that a cleaning
interrupted part-way has shown what it removed, then their count (an
interrupt stops it between two removals: see [Interrupts](#the-command-line-programs)
below the table of exit statuses); what it cannot remove it reports on
standard error and goes on, and it exits with 3 if anything failed.

> **Why `clean-dir` on a Mac keeps a `.DS_Store` beside files that stay.**
> A `.DS_Store` holds the view settings of its folder (icon positions, sort
> order, window size) and the Finder comments of the files and folders in
> it, and it is the only copy of those comments that the Finder reads. A
> second copy of each comment stays in the extended attribute
> `com.apple.metadata:kMDItemFinderComment` of its file, but the Finder
> does not read it: delete the `.DS_Store`, and the comments are gone from
> the Finder. So on a Mac a `.DS_Store` goes only once everything else in
> its folder is gone or is junk, and the folder holds no subfolder. A junk
> file whose deletion failed counts as junk: the `.DS_Store` beside it goes,
> and the junk file stays, reported as a failure. **On every other
> platform, where only a Mac would read it, a `.DS_Store` is plain junk and
> always goes.** `desktop.ini`, its counterpart on Windows, is plain junk on
> every platform: deleting it only resets how Explorer shows the folder.
> (See [The platform rule](#the-platform-rule).)

The examples were made on a Mac; on every other platform each `.DS_Store`
in them is plain junk, and goes with the first cleaning that reaches it.

```console
$ clean-dir project
removed project/notes.temp
removed 1 file
$ clean-dir --dry-run --recursive project
would remove project/docs/Thumbs.db
would remove project/src/__pycache__/main.cpython-312.pyc
would remove 2 files
$ clean-dir --recursive --unsafe project         # on a Mac
removed project/docs/Thumbs.db
removed project/docs/draft.txt~
removed project/docs/.DS_Store
removed project/src/__pycache__/main.cpython-312.pyc
removed 4 files
$ clean-dir --recursive Volume                   # Volume/.Trashes is never entered
removed 0 files
$ clean-dir Volume/.Trashes/501
clean-dir: not cleaned: found non-junk entry 'Volume/.Trashes/501': it lies inside a directory listed as not safe to delete (directory name ".Trashes"): Per-volume Trash folder of macOS; it holds files that people have moved to the Trash and may still restore.
$ clean-dir --dry-run --recursive shared         # shared/locked cannot be written
would remove shared/a.temp
would remove 1 file
clean-dir: incomplete: 1 failure
clean-dir: would fail: I/O error on 'shared/locked/b.temp': Permission denied (os error 13)
$ clean-dir --recursive shared
removed shared/a.temp
removed 1 file
clean-dir: incomplete: 1 failure
clean-dir: failed: I/O error on 'shared/locked/b.temp': Permission denied (os error 13)
```

In the third example `project/docs/.DS_Store` went, on a Mac, because
everything else in `project/docs` went with it (`Thumbs.db`, and
`draft.txt~` with `--unsafe`), and that folder holds no subfolder; the
`.DS_Store` of `project` itself stayed beside `README.md` and the folders
`src` and `docs`. The dry run of `shared` foresees the failure, in the
system's own words: a folder that this process may not write is reported
as such, never blamed on an access control list.

| Exit status | `is-junk-file`                                         | `remove-empty-dir`                                                     | `clean-dir` |
|-------------|--------------------------------------------------------|------------------------------------------------------------------------|-------------|
| 0           | the file is junk                                       | removed (with `--dry-run`: would be removed)                           | cleaned, with no failure (with `--dry-run`: none foreseen) |
| 1           | the file is not junk                                   | refused: the tree holds something that is not junk; nothing removed    | refused: `PATH` is, or lies inside, a folder listed as unsafe; nothing removed |
| 2           | not found, not a regular file, I/O error, usage error  | not found, not a directory, a folder of the operating system or of installed software (`/usr`, `C:\Program Files`), one inside it, or a tree that holds one, I/O or permission error (a refusal the check predicts included), usage error; nothing removed | not found, not a directory, the root of the system (under any path: a bind mount of `/`, and macOS's data volume), a folder of the operating system or of installed software or one inside it (a root included), a path through a share of this computer, `PATH` cannot be opened or listed, usage error; nothing removed |
| 3           | —                                                      | the removal began and stopped part-way; only junk was removed          | the cleaning met failures and carried on: each is printed, and only junk was removed (with `--dry-run`: failures foreseen) |
| 130, 143, 129 | —                                                    | interrupted by SIGINT (Ctrl+C), SIGTERM or SIGHUP (128 and the signal's number), and stopped between two removals: the count of what it removed is printed; only junk was removed | the same: every file removed has been printed, and their count is; only junk was removed |

**Interrupts.** `remove-empty-dir` and `clean-dir` catch SIGINT (Ctrl+C,
on Windows too), SIGTERM and SIGHUP: the walk stops between two removals,
never inside one, so that every removal made has been printed (by
`clean-dir`, each file as it went) and the count of what was removed is
printed, with the words `interrupted by signal 2: stopped part-way; only
junk was removed` on standard error, and the program exits with the
conventional status, 128 and the signal's number (130 for SIGINT, 143 for
SIGTERM, 129 for SIGHUP). A dry run interrupted so changes nothing, as
before. Before 0.4.0 an interrupt ended the program at once, and the line
of the last removal was lost about one time in two (the second review of
0.4.0). SIGKILL, which no program can catch, still ends it at once; what
it removed is then junk alone, but its last line may be lost.

The status is always that of what the program did. If the answer cannot be
written to standard output (a pipe whose reader has gone, a full disk), the
program says so on standard error and repeats the answer there
(`remove-empty-dir: it would have printed: removed 2 directories, 3 files`);
the status does not change, and no program ever exits with Rust's panic
status, 101. Every message that the programs write on standard error
begins with the program's name (`clean-dir: failed: …`), but a usage error,
which the parser of the arguments reports: it begins with `error:`, and
the program exits with 2.

### Paths as the programs print them

Every path that the programs print, on standard output (the files of a
cleaning) or in a message on standard error (the path that an error or a
refusal names), is escaped, so that no name can forge a line of the output,
which a script reads line by line, or drive the terminal, and so that a
name that is not valid text is shown as it is. The escaping changes an
ordinary name not at all, and can be read back exactly. A name is read as
the system holds it: on Unix as its bytes, decoded as UTF-8; on Windows as
its UTF-16 code units. Then:

- every control character (Unicode's category Cc: U+0000 to U+001F, DEL
  and U+0080 to U+009F) is escaped: tab, line feed and carriage return as
  `\t`, `\n` and `\r`; every other C0 control, and DEL, as `\xHH`, two
  lower-case hexadecimal digits (ESC is `\x1b`); a C1 control as `\u{HH}`
  (NEL is `\u{85}`);
- every line separator and paragraph separator (U+2028 and U+2029, which a
  reader of Unicode lines takes for the end of a line, as it takes NEL,
  U+0085, a C1 control) and every bidirectional control (U+061C, U+200E,
  U+200F, U+202A to U+202E and U+2066 to U+2069, which reorder what a
  terminal shows: a name `report` U+202E `fdp.exe` shows as `reportexe.pdf`)
  is written `\u{…}` (`\u{2028}`, `\u{202e}`), as is everything else
  escaped (the second review of 0.4.0);
- on Unix, a byte that is not part of valid UTF-8 is written `\xHH`
  (`\xff`), so that U+FFFD never stands for bytes that are not text; on
  Windows, an unpaired surrogate is written `\u{…}` (`\u{d800}`);
- a backslash is doubled exactly where it would otherwise begin an escape:
  before `\`, `n`, `r`, `t`, `x` or `u`, or before a character that is
  itself escaped. Elsewhere it is printed as it is, so that a Windows path
  such as `C:\Users\Public` is printed unchanged, while `C:\Users\x\new` is
  printed `C:\Users\\x\\new`, and the share `\\server\share` is printed
  `\\\server\share` (the first backslash stands before another);
- everything else is printed unchanged.

To read a printed path back: a backslash followed by `\`, `n`, `r`, `t`,
`x` or `u` begins an escape (`\\` is one backslash, `\xHH` takes exactly two
hexadecimal digits and stands for that byte, or on Windows that code unit,
and `\u{…}` runs to its closing brace and stands for that character, or on
Windows that code unit); a backslash followed by anything else, or at the
end, is itself.

```console
$ clean-dir --dry-run names                       # four junk files, oddly named
would remove names/a\nb.temp
would remove names/back\\nope.temp
would remove names/back\slash.temp
would remove names/c\x1b[31m.temp
would remove 4 files
```

There the four files are named `a`, line feed, `b.temp`; `back\nope.temp`
with a real backslash before the `n`; `back\slash.temp`, whose backslash
stands before an `s` and is not doubled; and `c`, ESC, `[31m.temp`, which
printed as it is would have turned the terminal red.

## The libraries

| Rust (`jetsam`)                                              | Python (`junk_cleaner`)                                     | Purpose |
|--------------------------------------------------------------|-------------------------------------------------------------|---------|
| `is_junk_file(path, &options) -> bool`                       | `is_junk_file(path, *, unsafe=False) -> bool`               | The brief's question; any failure answers `false`. |
| `classify(path) -> Result<NameVerdict>`                      | `classify(path) -> NameVerdict`                             | The same, telling "not found", "not a regular file" and I/O errors apart, with the deciding rule (which says whether it is overridable); companions and describers settled by looking beside them, `.tmp` by its age. On Windows a file on the system's list of files to rename or delete at the next restart is `PendingReboot` (Python `Verdict.PENDING_REBOOT`), whatever its name or age. It takes no option: it reports the verdict of the rules and of that list. |
| `classify_name(name)`, `is_junk_name(name, &options)`        | `classify_name(name)`, `is_junk_name(name, *, unsafe=False)` | Decide a file name alone, without touching the file system (so without an age: a `.tmp` is unsafe to them; and without the list of reboot operations, which a name cannot know). |
| `classify_directory_name(name)`                              | `classify_directory_name(name)`                             | Decide a folder name alone (junk, describer, unsafe or unlisted), exactly as a removal and a cleaning judge every folder. |
| `remove_empty_dir(path, &options) -> Result<RemoveOutcome>`  | `remove_empty_dir(path, recursive=False, *, unsafe=False) -> RemoveOutcome` | Remove a tree of junk. |
| `check_removable(path, &options)`                            | `check_removable(path, recursive=False, *, unsafe=False)`   | What `remove_empty_dir` would remove; changes nothing at all (it opens, reads and closes). |
| `clean_dir(path, &options) -> Result<CleanOutcome>`          | `clean_dir(path, *, recursive=False, unsafe=False) -> CleanOutcome` | Remove the junk files of a directory or tree, and nothing else; no directory is ever removed. |
| `check_clean(path, &options)`                                | `check_clean(path, *, recursive=False, unsafe=False)`       | What `clean_dir` would remove, and the failures it can foresee; changes nothing at all. |
| `Options::new().recursive(bool).allow_unsafe(bool)`          | the keyword arguments `recursive` and `unsafe`              | The options (both off by default). The Rust type is `#[non_exhaustive]` and built with methods, so a later option breaks no caller; `is_recursive()` and `allows_unsafe()` read them back. |
| `data::{extensions, filenames, directories, patterns, directory_patterns}`, `data::{find_extension, find_filename, find_directory}` | the same functions at the top level | The rules themselves (`Rule`: kind, key, category, safe, companion, describer, overridable, protected_on, junk_after_hours, overridable_after_hours, fork_check, note). `find_directory` is the exact look-up alone. |

`RemoveOutcome` holds the counts of directories and files removed;
`CleanOutcome` the files removed (Rust: `removed`, a vector of paths, each
the path given joined with its place in the tree; Python: `removed`, a tuple
of strings), in the order met, with `files_removed` and a display such as
`3 files`, and `unsafe_suspended`, which says that the unsafe option was
given and suspended: on Windows, the list of files to rename or delete at
the next restart could not be read, and what the option alone would have
removed was kept (see [Files judged by their age](#files-judged-by-their-age)).

In Python a `str` path that the file system cannot encode (a lone
surrogate, outside the range `U+DC80` to `U+DCFF` that `os.fsencode` turns
back into bytes, on POSIX) names no file there: `is_junk_file` answers
`False`, and `classify` raises `JunkCleanerIOError` with `errno` `EINVAL`
("the path cannot be encoded as the file system stores names"); the
judgements of a name alone judge such a name as the bytes that Windows
would store for it (UTF-8 with the surrogate passed through, the encoding
that Rust calls WTF-8), so that it gets one verdict on every platform, and
never raise.

A verdict is one of these (Rust: the `NameVerdict` enum, each with its
rule where one decided, and `#[non_exhaustive]` since 0.4.0, so a `match`
on it needs an arm for the verdicts a later release may add; Python:
`NameVerdict.verdict`, a `Verdict`, and `NameVerdict.rule`):

| Rust              | Python                   | Conformance word | Given by                         | Means |
|-------------------|--------------------------|------------------|----------------------------------|-------|
| `Junk(rule)`      | `Verdict.JUNK`           | `junk`           | a name, or a file on disk        | Safe to delete. The rule is a safe one, or the unsafe one that let the file go: by its age (an old `.tmp`), or, in a judgement made with the unsafe option, as overridable. |
| `Unsafe(rule)`    | `Verdict.UNSAFE`         | `unsafe`         | a name, or a file on disk        | A known name, but what carries it is not junk (with the unsafe option, a rule that is not overridable; for a `.tmp`, one too young). |
| `Companion(rule)` | `Verdict.COMPANION`      | `companion`      | a name, or a file on disk        | From a name alone, "it depends on what it accompanies"; from `classify`, which has looked, the file it accompanies is still there and is not junk. |
| `Describer(rule)` | `Verdict.DESCRIBER`      | `describer`      | a name, or a file on disk        | From a name alone, "it depends on what lies beside it"; from `classify`, something it describes is still there. |
| `Unlisted`        | `Verdict.UNLISTED`       | `unlisted`       | a name, or a file on disk        | No rule matches the name. |
| `PendingReboot`   | `Verdict.PENDING_REBOOT` | `pending-reboot` | a file on disk alone, on Windows | It is named in the system's list of files to rename or delete at the next restart: kept, whatever its name or age, and it has no rule. Also given where it cannot be told whether the file is listed (it fails closed). |

Errors: Rust's `JetsamError` has the variants `NotFound`, `NotADirectory`,
`NotAFile`, `ContainsNonJunk { path, reason }`, `Io { path, source }`,
`Incomplete { removed, source }` and `IncompleteClean { cleaned, failures }`
(a cleaning that met failures and carried on: what it removed, and every
failure, each an error with its path and cause); a `NonJunkReason` is `Unlisted`,
`Unsafe(rule)`, `NotRegular(kind)`, `Subdirectory`, `MountPoint`,
`Accompanies(rule)` (a companion whose file arrived during the removal),
`InsideUnsafe(rule)` (a target inside a folder such as `.Trashes`),
`NamedStreams`, `PendingReboot` (on Windows, a file on the list of files
to rename or delete at the next restart) or `UnsafeSuspended(rule)` (on
Windows, a file that the unsafe option would have let go, while that list
cannot be read and the option is suspended; the rule is the one that
refuses it without the option). `NonJunkReason` is `#[non_exhaustive]`, as
`JetsamError` is. Python
raises `PathNotFoundError` (also a `FileNotFoundError`),
`junk_cleaner.exceptions.NotADirectoryError` (also the built-in of that
name, and no longer exported by `from junk_cleaner import *`, so that it
cannot replace the built-in there), `NotAFileError`, `ContainsNonJunkError`
(with `path`, `entry_name`, `reason`, `rule`, `kind`; the reasons are those
of Rust, `NonJunkReason.UNSAFE_SUSPENDED` among them), `JunkCleanerIOError`
(also an `OSError`), `IncompleteRemovalError` (with `removed`, and the cause
as `__cause__`), `IncompleteCleanError` (with `cleaned`, a `CleanOutcome`,
and `failures`, a tuple of the errors met) and `DataError`, all subclasses of
`JunkCleanerError`. All of them survive pickling with their attributes and
their messages, so that a refusal in a worker process reaches its pool; the
chained `__cause__` does not, as for every Python exception: an
`IncompleteRemovalError` unpickled has none, and across a
`ProcessPoolExecutor` its cause survives as text alone, in the worker's
traceback that the pool sets as the `__cause__` of the error it raises (a
`concurrent.futures.process._RemoteTraceback`), never as the object. The
failures of an `IncompleteCleanError` are attributes, and cross with it.

The full Rust documentation is built with `make doc`; the Python package's
docstrings carry the same, with examples that run as tests.

## How a name is decided

There are five kinds of rule, and a name is only ever compared with the
rules of its own form:

| Kind              | Matches                                     | Comparison                                   | Examples |
|-------------------|---------------------------------------------|----------------------------------------------|----------|
| file name         | the whole name of a **regular file**        | exact, case-sensitive                        | `.DS_Store`, `Thumbs.db`, `Desktop.ini` |
| pattern           | the whole name of a **regular file**        | `*` stands for any run of characters         | `~$*`, `*.!ut`, `._*` (companion) |
| extension         | the text after the last dot of a **regular file**'s name | case-insensitive, ASCII letters only | `temp`, `crdownload`, `lock` |
| directory         | the whole name of a **directory**           | exact, case-sensitive; an unsafe folder name also without regard to ASCII case | `@eaDir`, `__pycache__`, `.Trashes` |
| directory pattern | the whole name of a **directory**           | `*` stands for any run of characters, without regard to ASCII case; never safe | `.Trash-*`, `*.inprogress` |

**A regular file** is compared as the bytes the operating system stores, so
names that are not valid UTF-8 are classified too:

1. an exact **file name** decides alone. It is the most specific rule there
   is, and the build refuses data in which a safe exact name is also
   matched by an unsafe rule;
2. otherwise, any **unsafe** rule that matches decides, whether it is a
   pattern or the extension: a name is junk only if nothing that matches it
   says otherwise. This is what keeps the broad pattern `._*` from making
   junk of `._notes.md.swn`, a Vim swap file holding unsaved work. An
   unsafe rule can itself let a file go: a file that a rule judges by its
   age, once it is old enough (`.tmp`: see
   [Files judged by their age](#files-judged-by-their-age)), and, with the
   unsafe option, a name that only overridable rules match. A name that
   several unsafe rules match is junk only if **every** one of them lets it
   go, each by its own condition;
3. otherwise the first matching safe **pattern** in the data decides;
4. otherwise a safe **extension** decides: the text after the last dot,
   compared without regard to ASCII case (so `REPORT.TEMP` is junk, while no
   non-ASCII look-alike of a letter ever matches). A name has no extension
   when it has no dot, when its only dot is its first character
   (`.profile`), or when it ends with a dot.

**A directory** is compared with the directory names and the directory
patterns only, and an unsafe folder name also without regard to ASCII case.
The same judgement serves wherever a folder is judged — the folder a
removal is asked to remove, every folder above it, every folder met inside
the tree, and `classify_directory_name`:

1. an exact **directory name** decides alone, safe or not;
2. otherwise an **unsafe** directory name that equals the folder's name
   without regard to ASCII case decides: `.trash` is the unsafe `.Trash`,
   and `.TRASHES` the unsafe `.Trashes`. Of two unsafe names that are equal
   so, the first in the data decides (`$recycle.bin` is `$Recycle.Bin`,
   which comes before `$RECYCLE.BIN`);
3. otherwise the first unsafe **directory pattern** that matches the name
   without regard to ASCII case decides: `.Trash-1001` and `.trash-1234`
   match `.Trash-*`, the Trash of every user of a Linux desktop on a
   removable volume, and `2026-12-02-143000.inprogress` matches
   `*.inprogress`, the backup that Time Machine is making on an APFS backup
   disk;
4. otherwise the folder is unlisted.

So when the case of a folder's name leaves any doubt, a removal always
refuses and never removes: a case-insensitive volume, the default on macOS
and Windows, opens `.Trashes` when asked for `.trashes`. Safe folder names
— junk and describer folders — match their exact name alone, so
`.appledouble` is not the `.AppleDouble` folder and is never removed whole
as junk; the build refuses data in which a safe folder name equals an unsafe
one, or is matched by an unsafe directory pattern, without regard to ASCII
case. Only the ASCII letters `A` to `Z` fold (see
[Known limitations](#known-limitations)). There is no directory pattern
that is safe: removing folders whole by the shape of their names is a
decision the project owner has not taken, and the schema refuses one.

**A companion** is a file whose name is a companion pattern's prefix
followed by the name of another file: the AppleDouble file `._holiday.jpg`
that macOS writes beside `holiday.jpg` on volumes without extended
attributes (FAT, exFAT, SMB, NFS), holding that file's extended attributes
and resource fork. A companion is junk once the file it accompanies is
**gone**, or is **junk itself**; on macOS, while that file is there and is
not junk, the companion is kept, because deleting it would lose the file's
metadata. Off macOS it is also junk beside a file that stays if nothing has
touched it for more than ten minutes and it is read and holds no resource
fork with content (see [The platform rule](#the-platform-rule)). The file
is judged by the name the volume stores, never by the spelling the
companion implies: on a case-insensitive volume `._desktop.ini` may find
`Desktop.ini`. The companion of a file or a folder on Windows' list of
files to rename or delete at the next restart is kept, whatever it holds,
inside a junk folder too, and is never read (see
[Files judged by their age](#files-judged-by-their-age)).

A name that the companion pattern `._*` matches is a **companion first**,
whatever its own name's rules allow. Its own rules are judged first, and a
name that they refuse is unsafe, whatever lies beside it (`._notes.md.swn`
without the unsafe option, above); but a name that its own unsafe rules let
go (an old `._report.tmp` by the rule of `.tmp`; with the unsafe option a
`._Makefile~`, which the overridable `*.*~` matches) goes only if the
companion is released as well: its file (`report.tmp`, `Makefile~`) gone
or junk, or, off macOS, its contents read and its quiet period passed. Both
must agree (the hostile review of 0.4.0 found such names deleted beside
files that stayed, and with them those files' tags, Finder information or
resource forks). Once released, its verdict names its own rule, the one
that let its name go (`extension "tmp"`, as the examples of
[`is-junk-file`](#is-junk-file---explain---unsafe-path) show), and
otherwise the companion pattern `._*`.

**A describer** holds metadata about the *other* entries of its folder: the
`.DS_Store` of the Finder (icon positions, view settings and Finder
comments, of which it holds the only copy the Finder reads), the
`.AppleDouble` folder of Netatalk (the resource forks of the files beside
it, for classic Mac files their whole content) and the `@eaDir` folder of a
Synology NAS (thumbnails, but also the extended attributes and resource
forks of the files beside it). A describer is judged **whole**: it is junk
only once **every other entry of its folder** is gone or junk; while
anything it may describe is there — a file that is not junk, a subfolder, a
companion of something that stays — it is kept. `is_junk_file` on a
`.DS_Store` therefore lists its folder. jetsam does not try to tell which
entry a describer describes, which would need the naming schemes of
Netatalk and Synology (the owner's decision 6 of 2nd December 2026). Off
macOS a `.DS_Store` is no describer at all, but plain junk (see below).

**Forms never cross**: a regular file called `@eaDir` is not the junk folder
`@eaDir`, a folder called `.DS_Store` is not the junk file, and a symbolic
link is never junk whatever its name — nor are pipes, sockets or devices.

### The unsafe option

Every unsafe *file* rule says whether the only risk of deleting what it
matches is the loss of a temporary or backup copy: `overridable = true` or
`false`, with no default, each reviewed with evidence, as every rule is
(see [What "safe" means](#what-safe-means) for the 37 that are). With the
unsafe option a regular file whose name only overridable rules match counts
as junk; without it, they are refused, as in 0.3. The judgement **fails
closed**: a name that an overridable rule and any rule that is not
overridable both match stays refused. So `report.bak` goes with the option
and `.#report.bak`, an Emacs lock that the pattern `.#*` matches, does not;
`.notes.txt.swp`, the Vim swap file of a hidden file, matches the
overridable `.*.swp` but also `*.swp`, which is not overridable (SOLIDWORKS
saves VBA macros as `.swp`), so it stays refused too; and `.notes.txt.un~`,
the persistent undo history that Vim keeps beside `notes.txt` (`:set
undofile`), matches the overridable editor backup `*.*~` but also `*.un~`,
which is not overridable, so it is never junk, with the option or without
it, while the backup `notes.txt~` goes with it. The editor backups that the
option lets go are those of the pattern `*.*~`, a name with a dot before
the tilde (`NAME.EXT~`); a backup of a name without an extension
(`Makefile~`) matches no rule, and stays. An exact file name still decides
alone, as without the option. The option also lets a `.tmp` go after 2
days rather than 30 (see
[Files judged by their age](#files-judged-by-their-age)). **No folder is
ever affected**: the Trash, snapshots, Time Machine and version stores are
refused whatever the option says, and the schema refuses `overridable` on
a folder rule (inside a junk folder, everything is junk, with or without
the option, a folder named like one of them included: see
[How a removal works](#how-a-removal-works-and-what-it-guarantees)).
Companions and describers are judged as without the option, except that
the option can make junk of the file a companion accompanies, and with it
the companion; a companion whose own name the option lets go
(`._Makefile~`) goes only if it is released as a companion too (see
[How a name is decided](#how-a-name-is-decided)). On Windows, while the
system's list of files to rename or delete at the next restart cannot be
read, the option is **suspended**, and what it alone would let go stays
(see the next section).

### Files judged by their age

A `.tmp` file is not overridable: Windows names every temporary file
`<prefix><hex>.TMP`, the installer system NSIS stages libraries that are in
use as `.TMP` files and renames them into place at the next restart, and
`.tmp` is the working file of countless running programs and, after a
crash, the only copy of a Word or PowerPoint document. But a `.tmp` file
that nobody has touched for a month is junk by any measure, and people
expect it to go. So the rule `tmp` carries two thresholds
(`junk-after-hours = 720`, `overridable-after-hours = 48`; the owner's
decision 9 of 2nd December 2026):

- a `.tmp` file **older than 30 days** is junk;
- with the unsafe option, one **older than 2 days** is junk;
- a younger one is refused as unsafe, as is any `.tmp` that another unsafe
  rule also matches (`~$report.tmp`, the owner file of Word, at any age).

A file's age is the time since its **last modification** (the owner's
decision 15 of 2nd December 2026). Copying tools (Explorer, the Finder,
`rsync -a`) keep the modification time and give the copy new change and
creation times, so an old `.tmp` copied onto a USB stick is still old;
and a file still being written is young, however long ago it was
created. The time a file was last read does not count: backups, indexers
and virus scanners read files, and no `.tmp` on a backed-up disk would
ever age. A time in the future makes a file young, and so does a time that
is not known or names none: on Windows a time at or before 1st January
1601 (a `FILETIME` of 0, which a file system that keeps no time reports,
or of 2^63 or more) names none.

The case that made `.tmp` unsafe is met by Windows itself: NSIS stages a
library that is in use as a `.tmp` file whose modification time is the
library's build date, years ago, and has Windows rename it into place at
the next restart. Windows keeps the list of those renames, and of the
deletions it makes at its next start, in two registry values of
`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`,
`PendingFileRenameOperations` and `PendingFileRenameOperations2`, which the
session manager reads in that order, as one list of pairs (a source, and a
destination that is empty for a deletion); `MoveFileEx` with
`MOVEFILE_DELAY_UNTIL_REBOOT` writes them, as NSIS and Windows Update do.
**On Windows a file named there, as the source or the destination of an
operation, is never junk**, whatever its name or age, and nor is any file
inside a folder named there (a folder renamed or deleted at the restart
takes its contents with it). How the list is read:

- both values are read and merged, each at whatever size the system
  reports, up to 64 MiB (beyond that, the list is unreadable); an absent
  value is an empty list. The Rust crate reads them through its one
  audited module of system calls, and the Python package through ctypes
  (`RegGetValueW`, as the crate does), not through `winreg`;
- every leading marker of an entry is removed, in any order and number:
  `*` followed by digits (`*1` and `*2`, which current Windows 10 and 11
  themselves write before a source), `!` (the rename replaces an existing
  file) and `@`;
- `\??\`, `\DosDevices\` and `\GLOBAL??\` name the same thing (with `UNC\`
  after them, a share); `\Device\Mup\` names a share; any other
  `\Device\NAME\…` names a file through every drive and every volume name
  that stands for that device (`QueryDosDeviceW`, asked only where an entry
  needs it), and a file reached through any of them is listed; a Win32 path
  (`C:\…`, `\\?\…`, `\\.\…`, `\\server\share\…`) is taken as written,
  verbatim (a `..` in it, and trailing dots and spaces, are kept), and the
  file of that exact path is kept: no program that queues an operation
  writes one, and the session manager acts on none, so this only ever
  keeps more;
- an entry that still cannot be resolved (a relative path, the relative
  path of a drive such as `C:x`, a share without its server or its name, a
  prefix with nothing after it, a device that no drive or volume stands
  for, or that a malformed volume name stands for) makes the whole list
  **unreadable** for that call: a file that it might name could not be
  recognised.

A file is listed when its identity is that of a listed file (which catches
8.3 short names and links), or when its final path, read through its
handle, is a listed path or lies inside one. Paths are compared final on
both sides, whatever form either is written in (`MoveFileEx` writes an
entry as its caller spelled it, 8.3 short names included, and a target may
be given so): each listed path is made final too, a file of known identity
included (another file put in its place later is another identity, which
only its path shows to be listed), and one that is not there yet through
its nearest folder that is, the rest joined to it as written
(`C:\PROGRA~1\App\new.dll` names `C:\Program Files\App\new.dll`); a
final component that is the 8.3 short name of a file not yet there cannot
be resolved, since no file has that short name yet. Paths are compared as
NTFS compares names: by their UTF-16 units, each in upper case by NTFS's
own table of
Windows 7 and later (`$UpCase`, as ntfs-3g reconstructs it; one table, the
same in both libraries, whatever version of Unicode either knows; a volume
formatted by an earlier Windows keeps an earlier table, which differs in a
few hundred rarely used characters). A file of which neither can be had is
taken to be listed, and so is one whose final path cannot be had where the
list names a folder, or a listed path that could not be examined: the
judgement fails closed. A listed folder is itself never removed. Each call
reads the two values, and looks once at each listed file (twice at a
listed folder, or at a path whose identity cannot be had).
The list is read once on each call (it changes over time). Every function
that judges a file on disk consults it for every verdict it gives, before
the name is judged: `classify` answers `PendingReboot` (Python
`Verdict.PENDING_REBOOT`), `is_junk_file` answers `false`, a removal
refuses such a file for that reason (`NonJunkReason::PendingReboot`)
whatever its name, and a cleaning keeps it. **The companion of a listed
file or folder is kept** by all of them, whatever it holds, inside a junk
folder too (where every other file is junk), and is never read (off macOS
a companion beside a file that stays is otherwise read: see
[The platform rule](#the-platform-rule)); the describer of its folder is
kept too.

**While the list is unreadable** (absent is not unreadable), the judgement
of that call fails closed in two ways. Every age is reckoned from the
**newest** of the file's modification, change and creation times, which a
staged library's fresh change and creation times keep young. And the
**unsafe option is suspended**, so that what it alone would let go (the
files of the overridable rules, and `.tmp` files between 2 and 30 days
old) stays. Each interface says so: a removal refuses a file that the
option would have let go with a reason of its own,
`NonJunkReason::UnsafeSuspended` (Python `NonJunkReason.UNSAFE_SUSPENDED`,
conformance word `unsafe-suspended`: "… the unsafe option would let it go,
but it is suspended: the system's list of files to rename or delete at the
next restart could not be read"); a cleaning sets
`CleanOutcome.unsafe_suspended`, and `clean-dir` says on standard error
"the unsafe option is suspended: the system's list of files to rename or
delete at the next restart could not be read, so only safe junk goes"; and
`is-junk-file --unsafe --explain` adds the same words to its explanation.
A `._NAME` is judged then as at any other time: a list that cannot be read
names nothing that can be recognised, so the companion of a file that it
might name is not known to be one, and off macOS it is read, and goes if
nothing has touched it for ten minutes and it holds no resource fork with
content (the quiet period is always reckoned from the newest of its times,
as every age then is; and the reading is no rule of the unsafe option,
which is what that state suspends).

Every function that looks at a file on disk judges its age, and on Windows
`classify` and `is_junk_file` take a file's times from the same place as a
removal and a cleaning (the engine's `FileBasicInfo`, the change time
included, which the standard libraries do not give), so that they never
give two answers. `is_junk_name` and `classify_name`, which see a name
alone, cannot judge an age, so to them a `.tmp` is unsafe, and they cannot
know the list either.

A removal or a cleaning makes sure of a file judged by its age (or of a
`._NAME` judged by its contents: see the next section) again as it deletes
it (see
[How a removal works](#how-a-removal-works-and-what-it-guarantees)): a file
whose times have changed since it was judged is young again, and stays,
and so does a file of which no time is known ("its times are not known, so
it cannot be shown unchanged since it was judged, and it stays"). On
Windows the deleting handle reports the times itself, and it shares
reading alone, so that **a file that any program holds open for writing is
kept**, refused as in use, and the check foresees it: on FAT, exFAT, ReFS
and NTFS before Windows 10 1809 a file's modification time changes only
when the handle that writes it closes, so a `.tmp` being written can look
old until then.

### The platform rule

`.DS_Store` and `._NAME` are written by macOS and read by macOS alone. On
macOS they keep their protection (a describer, and a companion); **on every
other platform** (Linux, Windows and the rest), where nothing reads them, a
`.DS_Store` is **plain junk**, and a `._NAME` goes beside a file that stays
too, if it holds no resource fork with content and nothing has touched it
for ten minutes (the owner's decisions 7 and 14 of 2nd December 2026, and
the quiet period decided on the hostile review of 0.4.0). The platform is
the one the library or program runs on. The rule covers two of the four
kinds of metadata that serve Macs, not all four:

| Rule | Written and read by | Lost if deleted where no Mac reads it | Protected |
|------|---------------------|----------------------------------------|-----------|
| `.DS_Store` | macOS (the Finder) | icon positions, view settings and Finder comments, when the volume next meets a Mac | on macOS |
| `._NAME` | macOS, on volumes without extended attributes; Samba's `vfs_fruit`, on Linux servers that serve Macs | NAME's tags, Finder information and resource fork | on macOS; elsewhere while it holds a resource fork |
| `.AppleDouble` | Netatalk, running on Linux, serving Macs | the resource forks of the server's live files | everywhere |
| `@eaDir` | Synology DSM, which is Linux | extended attributes and resource forks the NAS cannot rebuild | everywhere |

For the first two the platform running jetsam is a good guide to whether a
Mac reads them; for the last two it inverts, since a Linux server is
exactly where they are read, so they stay protected on every platform.

`._NAME` is read before it goes, off macOS, because of Samba. Its module
for Macs, `vfs_fruit`, the standard way in which a Linux server or a NAS
serves Macs (and required for Time Machine over SMB), keeps each file's
resource fork in a `._NAME` file on the server by default (`fruit:resource
= file`: "use a ._ AppleDouble file compatible with OS X and Netatalk", in
[Samba's manual of vfs_fruit](https://www.samba.org/samba/docs/current/man-html/vfs_fruit.8.html)),
hidden from its clients by `fruit:veto_appledouble`. Treated as plain junk
there, they would be live resource forks deleted. So off macOS a `._NAME`
beside a file that stays is junk only if all of this holds:

- **nothing has touched it for more than ten minutes**: the newest of its
  modification, change and creation times is more than 10 minutes old (a
  time in the future, or none known, is young). This is the owner's
  **quiet period**, decided on the hostile review of 0.4.0: Samba creates or
  truncates a `._NAME` with a header that declares an empty fork, and
  writes the fork afterwards, through a descriptor that it holds, so a
  fresh `._NAME` can be caught between the two; every write makes it young
  again;
- it is read **with certainty** as an AppleDouble file (the format that
  RFC 1740 describes for version 1, and version 2 alike): the magic number
  `0x00051607`, the version `0x00010000` or `0x00020000`, and a table of
  entries, an ID, an offset and a length each, in which every entry, an
  empty one included, lies after the header and the table and within the
  file, no two entries that carry bytes overlap, and the resource fork
  (entry 2) and the Finder information (entry 9) each appear once at most;
- **every byte of the file is claimed**: every byte after the table
  belongs to exactly one entry that carries bytes (in the order of their
  offsets they begin at the end of the table, each where the one before
  ends, and the file ends where the last of them ends), and the resource
  fork, where there is one, is the last entry (no other entry, an empty one
  included, ends after its offset). Samba writes the bytes of a fork before
  the length that the header gives them, so a fork being written looks, for
  an instant, like an empty fork followed by bytes that no entry claims;
  and an empty entry claims no byte, so a fork's bytes placed after an
  empty fork and before an empty entry at the end of the file are bytes
  that no entry claims too (the second hostile review of 0.4.0). There is
  one exception, a leftover of Samba's own: an empty entry 2, the last
  entry, where the claimed bytes end, followed by exactly the 286 bytes of
  the placeholder below and nothing more, which Samba leaves when its
  wiping of a blank fork stops between writing the header and truncating
  the file (`ad_convert_blank_rfork`, under
  `fruit:wipe_intentionally_left_blank_rfork`); those bytes are compared
  with the placeholder as a fork of that length is. Every file that macOS,
  Samba and Netatalk write is so: two entries, the Finder information from
  offset 50, and the resource fork after it to the end of the file;
- where entry 9 is longer than the 32 bytes of the Finder information, the
  list of extended attributes that macOS keeps after them (the layout of
  Apple's `copyfile.c`, which Samba writes too) is read with certainty and
  names no `com.apple.ResourceFork`, in any ASCII case: macOS's `dot_clean`
  would restore such an attribute as the file's resource fork. A list that
  cannot be read with certainty keeps the file. Such an entry 9 is read
  only **at offset 50, as the first of exactly two entries**, the layout
  that every writer uses: there `copyfile.c` (behind `dot_clean` and
  `ditto`), the kernel and Samba all find the list at offset 84, whereas
  for an entry 9 placed elsewhere `copyfile.c` still reads the list at
  offset 84 and Samba reads it after the entry, so that one could see a
  list naming no fork where `dot_clean` restores one (in the second hostile
  review of 0.4.0, `dot_clean` restored a 416-byte fork from such a file
  that had been judged empty). Anything else keeps the file;
- and it holds no resource fork with content: no entry 2, an entry 2 of
  length 0, or exactly the 286-byte placeholder "This resource fork
  intentionally left blank" that macOS writes (and Samba recognises; its
  bytes are taken from Samba's `source3/lib/adouble.c`, tag `samba-4.21.0`,
  and compared one by one).

Anything else keeps it: a fork with content, an unknown magic number or
version, an inconsistent table, bytes that no entry claims, a fork that is
not the last entry, attributes in an entry 9 placed elsewhere than at
offset 50 as the first of two entries, an attribute named as a resource
fork, a short file, an empty file, a file touched in the last ten minutes,
or a failure to read it.

**What is read** of a `._NAME`: its first 64 KiB at most (the whole of a
smaller file), which hold the header, the table and, in entry 9, the
records of the list of attributes, which must lie within those bytes (the
data of the attributes is never looked at, nor are the bytes of any entry
but these); and, where entry 2 is exactly 286 bytes long (or in Samba's
leftover), those 286 bytes. The file is read through a handle or descriptor
opened relative to its folder, never following a link (on Unix never
waiting on a pipe put in its place), and the reading is bound to the file
judged: the handle that reads reports the file's size, identity and times,
and a reading of another file, or of the file changed since it was judged
(or, the second reading, since the first), keeps it. Its deletion is then
bound to it as that of a file judged by its age is (see the previous
section).
It is read wherever its verdict depends on it: by `is_junk_file` and
`classify`, by a cleaning, and by the check of a cleaning (`check_clean`,
`clean-dir --dry-run`), which reads what the cleaning would read; a reading
changes nothing in the file, but, where the system records it, the time it
was last read. The check of a removal reads none, since there a companion
counts as junk while the file it accompanies must pass the check itself;
the removal reads one only just before it would unlink it, if that file
has come back meanwhile.

An orphaned `._NAME`, whose file is gone or is junk, is junk on every
platform without being read, judged by its name as any name is, and its
deletion is not bound to its times; on macOS a `._NAME` is never read; the
companion of a file or a folder on Windows' list of files to rename or
delete at the next restart is kept, and never read. `is_junk_name` and
`classify_name`,
which see no contents, answer that a `._NAME` is a companion on every
platform.

**The consequence, plainly:** cleaned off macOS, a USB drive or a share
that a Mac also uses loses its `.DS_Store` files, and with them the view
settings and the Finder's copy of the Finder comments, and the `._NAME`
files that hold no resource fork, and with them the tags and Finder
information of their files, and their other extended attributes, among
them the quarantine attribute (`com.apple.quarantine`) that macOS puts on
what came from the internet: back on a Mac such a file is no longer marked
as downloaded, and Gatekeeper, which reads that attribute, does not check
it when it is first opened, as it would have. The `._NAME` files that hold
a resource fork stay. On a Mac, `clean-dir` keeps a `.DS_Store` beside
files that stay (see
[`clean-dir`](#clean-dir---recursive---dry-run---unsafe-path)).

## What "safe" means

> A rule is safe only if deleting a match, while the program that created
> it is not running, can neither destroy data that exists nowhere else nor
> stop any program from working — **and** no widely used program gives the
> same name to things that would fail that test.

Temporary and scratch files, caches, thumbnails, automatically rebuilt
indexes, view-state metadata, compiler intermediates and incomplete
downloads that can be fetched again qualify. Backups, logs, crash dumps,
lock and owner files, swap and auto-recovery files, write-ahead logs,
registry and system databases, and anything with a common user-content
meaning do not; they stay in the data, marked unsafe, with the reason in
their note, so that every refusal can explain itself.

| Rules              | Total | Safe | Not safe | Of which overridable |
|--------------------|------:|-----:|---------:|---------------------:|
| Extensions         | 247   | 63   | 184      | 17                   |
| File names         | 36    | 19   | 17       | 9                    |
| Directory names    | 67    | 20   | 47       | never                |
| Patterns           | 31    | 9    | 22       | 11                   |
| Directory patterns | 2     | 0    | 2        | never                |

The safe ones:

- **extensions** (63): `temp`; the incomplete downloads `crdownload`,
  `partial`, `adadownload`, `dtapart`, `mxdl`, `opdownload`, `fdmdownload`,
  `ytdl`, `incomplete` and `dctmp`; the audio peak, waveform and proxy files
  `reapeaks`, `pkf`, `sfk`, `ewc2`, `wov`, `pek`, `sfap0`, `sfap1`, `sfap2`
  and `sfvp0`; the thumbnail, index and other caches `thumbdata`,
  `thumbdata3`, `thumbdata4`, `thumbdata5`, `imgcache`, `indexarrays`,
  `indexpositions`, `bridgecachet`, `little`, `objectcache`, `prmdc`, `exd`,
  `heu`, `ytf`, `nov`, `gid`, `dxvk-cache`, `xcuserstate`, `identcache`,
  `schdocpreview`, `pcbdocpreview`, and the fontconfig caches `cache-2` to
  `cache-9`; the build intermediates `tsbuildinfo`, `gch`, `ilk`, `iobj`,
  `ipch`, `lastbuildstate`, `dblite`, `fdb_latexmk` and `slxc`; and
  `steamstart`, `id3tag`, `lastupdated` and `conda_trash`;
- **file names** (19): `.DS_Store` (a describer), `.localized`,
  `.directory`, `Thumbs.db`, `thumbs.db`, `ehthumbs.db`,
  `ehthumbs_vista.db`, `desktop.ini`, `Desktop.ini`, `.BridgeCacheT`,
  `IconCache.db`, `AlbumArtSmall.jpg`, `pspbrwse.jbf`,
  `thumbnails-digikam.db`, `ZbThumbnail.info`, `fp-info-cache`, and the
  Android gallery caches `imgcache.0`, `imgcache.1` and `imgcache.idx`;
- **directory names** (20): the describers `.AppleDouble` and `@eaDir`;
  the thumbnail folders `.thumbnails`, `.sh_thumbnails`, `.xvpics`,
  `.@__thumb` and `.wdmc`; and the caches of language tools, removed whole:
  `__pycache__`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `.tox`,
  `.nox`, `.parcel-cache`, `.svelte-kit`, `.zig-cache`, `zig-cache`,
  `.ccls-cache`, `ipch` and `dist-newstyle`;
- **patterns** (9): `._*` (companion), `.thumbdata*`, the unfinished
  transfers of Resilio Sync and yt-dlp `*.!sync` and `*.part-Frag*`, the
  files that conda could not delete `*.conda_trash*`, the Explorer caches
  `thumbcache_*.db` and `iconcache_*.db`, and the Windows Media Player
  covers `AlbumArt_{*}_Large.jpg` and `AlbumArt_{*}_Small.jpg`.

The overridable ones (37), which the unsafe option counts as junk when no
other unsafe rule matches the name: 34 were proposed by a review of all
219 unsafe file rules and approved by the owner on 2nd December 2026, and
the owner's decision 13 of the same day made three more so, the partial
downloads of uTorrent, BitTorrent and BitComet, which were safe until then:

- **extensions** (17): the backups `bak`, `old`, `umb` (MemMaker's copy of
  `CONFIG.SYS` and `AUTOEXEC.BAT`, or a MikroTik User Manager database
  save), `sik` (the German Sicherungskopie of
  older Word) and `orig` (left by `patch` and merge tools); the editor
  copies `swo`, `swn` (Vim's second and third swap files), `kate-swp` and
  `autosave`; the configuration files that a package manager kept or set
  aside, `rpmsave`, `pacsave`, `dpkg-old`, `rpmnew`, `pacnew` and
  `dpkg-dist`; `blend1` (Blender's previous save) and `vbox-prev`
  (VirtualBox's previous machine settings);
- **file names** (9): the Vim swap files of a buffer without a name, `.swp`
  and `.swo` to `.swh`;
- **patterns** (11): the Vim swap files of hidden files `.*.swp` and of any
  file `*.swo`; the partial downloads of torrent clients, `*.!qB`
  (qBittorrent), `*.!ut` (uTorrent), `*.!bt` (BitTorrent) and `*.bc!`
  (BitComet), which can be fetched again only while the swarm lives;
  GLib's interrupted save `.goutputstream-*`; the editor backups `*.*~` (a
  name with a dot before the tilde, `NAME.EXT~`; Vim's undo files
  `.NAME.un~`, which it matches too, are refused by `*.un~`) and `#*#`; and
  the safe-write copies of JetBrains IDEs, `*___jb_tmp___` and
  `*___jb_old___`.

Every other unsafe file rule is not overridable, among them `*.swp` (also
SOLIDWORKS macros), `*.un~` (Vim's persistent undo history, added in 0.4.0),
`log`, `lock`, `db-wal`, `wbk`, `sav`, `pyc` and `tmp` (which is judged by
its age instead: see [Files judged by their age](#files-judged-by-their-age)).

Some unsafe ones, and why: the extensions `tmp` (after a crash, the only
copy of a Word or PowerPoint document, a KeePass vault or a Subversion
commit message; junk only once older than 30 days, or 2 days with the
unsafe option), `download` (scripts of a page saved by Chrome), `glh` (a
video hidden by Gallery Lock), `lai` (libtool: `make install` fails without
it), `lock` (`Cargo.lock`, `yarn.lock`), `db-wal` and `db-shm` (SQLite:
deleting them loses committed data), `log` (LevelDB keeps its write-ahead
log in `.log` files), `bak`, `old` and `wbk` (the only copy of a previous
version; `bak` and `old` are overridable), `sav` (game saves, SPSS data),
`pyc` (programs shipped without their source), `obj` (also 3D models),
`meta` (Unity), the Vim swap extensions `swo` to `swa` and `kate-swp`
(`swo`, `swn` and `kate-swp` overridable), and `icloud` (deleting a
placeholder deletes the document from iCloud); the folders `.Trashes`,
`$RECYCLE.BIN`, `.Trash`, `lost+found`, `.DocumentRevisions-V100`,
`.snapshot`, `Windows.old` and `.ipynb_checkpoints`, each in any ASCII case
of its name; the folder patterns `.Trash-*` (the Trash of each user of a
Linux desktop on a removable volume, beside the exact names `.Trash-0` and
`.Trash-1000`) and `*.inprogress` (the backup that Time Machine is making:
on an HFS+ backup disk it lies inside the unsafe `Backups.backupdb`, but on
an APFS one it is `<datestamp>.inprogress` at the root of the volume; the
owner's decision 12 of 2nd December 2026); and the patterns
`~$*` and `.~lock.*` (office lock files), `#*#` and `*.*~` (editor
backups, overridable), `*.un~` (the undo history that Vim keeps beside a
file as `.NAME.un~`, the only copy of it; not overridable, so that `*.*~`,
which matches it too, never lets it go), `.goutputstream-*` (an
interrupted save of GLib,
overridable), `*.!qB`, `*.!ut`, `*.!bt` and `*.bc!` (the partial
downloads of torrent clients, which may be the only copy of what a swarm
that has died gave; overridable), `._sync_*.db*`
(the sync journal of ownCloud and Nextcloud) and `.__afs*`.

## How a removal works, and what it guarantees

1. **Check.** The whole tree is walked and nothing is changed. Every entry
   must be junk:
   - a regular file whose name is junk; a companion; or a describer. A
     companion and a describer count as junk here, because whatever they
     describe is in the same folder, where it must itself pass the check
     or the whole removal is refused;
   - a junk or describer folder (`@eaDir`, `__pycache__`), which is entered
     and removed whole, whatever its entries are called (a folder named like
     an unsafe one inside `__pycache__` goes with it, by decision of the
     project owner), with or without `--recursive`;
   - with `--recursive`, any other folder, which is entered and judged entry
     by entry; without it, such a folder is refused.

   Anything else is refused: a file that is not junk, a folder listed as
   unsafe (`.Trashes`) in any ASCII case of its name (`.trashes`) or
   matched by a directory pattern (`.Trash-1001`), refused as unsafe with
   or without `--recursive` (but inside a junk or describer folder, which
   goes whole, as above), a symbolic link or junction, a special file, a
   mount point (another device, or on Linux another mount of the same
   device, a bind mount), and on Windows a folder that carries named data
   streams (`folder:notes`), which are not entries and may hold data that is
   not junk. The refusals that can be predicted are predicted
   here too — a directory this process may not modify, the macOS immutable
   and append-only flags, a sticky directory owned by someone else, an access
   control list that denies deletion (macOS puts one on `~/Desktop`;
   Windows ones are predicted too), and on Windows: a read-only file or
   folder, a write-protected medium, a read-only network share, a file or
   folder that another program holds open in a way that the removal cannot
   share (a console's current folder, for example; a holder that steps
   aside when asked is waited for, briefly), one that another program is
   deleting and still holds open, a file judged by its age or its contents
   that another program holds open for writing, and, on a volume where a
   deletion takes effect only once every program has closed the file (a
   network share, FAT, exFAT), a file that another program has open — so
   that if anything is refused, **nothing has been removed**, and the error
   names the first offending entry (entries are taken depth first, in
   bytewise order). Both libraries give each of these refusals in the same
   words. **The check changes nothing at all**: on Windows it opens each
   entry as the deletion will, and closes it again, and never asks the
   system to delete, to mark or to write anything (the tests record every
   system call that it makes, and find nothing but opens, queries, listings
   and closes; the check of a removal reads no file, while that of a
   cleaning reads the `._NAME` files that their contents may release: see
   [The platform rule](#the-platform-rule)). So a dry run changes nothing,
   whatever happens to it. What only an attempt to delete
   can learn is therefore not foreseen on Windows: a junk file that a
   running program has loaded (a DLL that an installer extracted and runs),
   and another program's opportunistic lock that the deletion would have
   to break and that the program does not let go of. The removal meets
   them, and stops part-way, having removed only junk (see
   [Known limitations](#known-limitations)).
2. **Remove.** The tree is walked again and every entry is checked again at
   the moment it is removed. On Windows each file is deleted through one
   handle opened on it relative to its folder, which nobody may move while
   it is open: the handle reports the file's identity and times, and a file
   that is not the one examined, or, for a file judged by its age or its
   contents, whose times have changed since, is not deleted. Elsewhere,
   before every deletion the folders from the parent of the target down
   are looked at (below), then a `._NAME` that its contents may release is
   read, and then the file's status is taken again with `fstatat`,
   relative to its folder's descriptor and without following anything,
   immediately before the `unlinkat`, and compared with the status it was
   judged by: what holds the name must still be a regular file of the same
   identity (device and inode), and, for a file judged by its age (`.tmp`)
   or its contents (a `._NAME` read off macOS), of the same modification
   time and newest time. Anything else keeps the file, and stops the
   removal ("it was moved or replaced while it was being removed", or "it
   was changed while it was being removed, and is young again"). Within
   each folder, ordinary entries go first, then companions (every name that
   the companion pattern `._*` matches, whatever its own rules say of it:
   `._x.tmp` goes after `x.tmp`) — each looked for once more just before it
   is unlinked, and judged by the name its folder stores (on a
   case-insensitive volume, `._Thumbs.db` finds a `THUMBS.DB`; the folder
   is listed once for all its companions): if the file it accompanies has
   arrived meanwhile, and is not junk, or is a file or a folder on
   Windows' list of files to rename or delete at the next restart, the
   companion stays and the removal stops, unless, off macOS, nothing has
   touched it for ten minutes and it is read and holds no resource fork
   with content (never for a listed file or folder; what is read must be
   the file examined, unchanged since, and its deletion is bound to it in
   the same way; a companion whose file is gone or junk is judged by its
   name alone, and its deletion is not bound) — then describers, each after
   the folder has been listed again, so that a describer goes only when
   nothing it could describe is left. Inside a junk folder, which goes
   whole, a companion is looked at so too, for a listed file or folder
   alone.
   Directories are removed with `rmdir`, which refuses a directory that is
   not empty. Junk that appears meanwhile (Finder writing a `.DS_Store`
   while the removal runs) is removed after a bounded relisting; anything
   else stops the removal. No folder being emptied may leave its place. On
   Windows every folder the removal holds, from the parent of the target
   down, is opened so that no other program can rename, move or delete it
   until the removal lets it go, just before removing it (Windows enforces
   this against every program of the computer, and a Windows server against
   every client of a share; a Samba server, which most NAS devices run,
   enforces it among its own clients only, so programs on the NAS itself
   are not held back). Elsewhere, before every deletion, every relisting and
   every removal of a folder, the parent of the target must still lie where
   it was found (looked at by its path), and each folder below it must still
   be the folder under its name. Either way a folder moved out of the tree
   is never emptied where it went, and one that leaves its place or is
   replaced stops the removal.

A folder listed as unsafe is refused **wherever it is met** — inside the
tree, as the target itself, or above the target, which is then refused as
lying **inside** it — but for one place: inside a junk or describer folder
met in the tree, which is removed whole with everything in it, a folder
named like an unsafe one included (the owner's decision of 2nd December
2026). It is refused in **any ASCII spelling** of its name, because every
folder is judged by the one judgement of
[How a name is decided](#how-a-name-is-decided): case-insensitive volumes
open `.Trashes` for `.trashes`, so `base/.trash` stops a recursive removal
of `base` as `.Trash` does, and `base/.Trash-1001` stops it by the pattern
`.Trash-*`. The target alone is also compared **by its identity** with the
directory that each unsafe folder name names exactly, which catches what no
comparison of names can foresee: `.Trashes` written with a long s, which a
volume that folds Unicode case opens as `.Trashes`, and the 8.3 short names
of Windows (`TRASHE~1`). A folder met inside a tree, or above the target,
is judged by its name alone (see [Known limitations](#known-limitations)). A
junk or describer folder named as the target is judged entry by entry, like
any other: `.AppleDouble` describes the files beside it, which may still
exist. Whether the target lies inside an unsafe folder is decided where its
opened parent really is, by the path the system reads back from the open
folder (`GetFinalPathNameByHandleW` on Windows, `F_GETPATH` on macOS,
`/proc/self/fd` on Linux), never by the path as typed, which a junction,
an 8.3 short name or a path longer than 260 characters could mislead.
Where that path cannot be read (or, on macOS and Linux, does not lead back
to the parent opened), the canonical path of the parent serves, once its
identity is shown to be the parent's; where neither can be had, the removal
is refused. On Windows the path given is read as Win32 reads it (trailing
dots and spaces dropped from every name) unless it is verbatim (`\\?\`) or
in the form of the NT namespace (`\??\`), when it is taken name for name.

The target itself is never followed if it is a symbolic link, with a
trailing separator too: `link`, `link/` and `link/.` (on Windows `link\`
and `link\.` as well, a junction included) are all refused as the link
(`not a directory: 'link/' is a symbolic link`, exit status 2), and nothing
is removed. As POSIX resolves `link/` (as `rm -r link/` takes it), the
removal would take the directory that the link leads to and leave the link
dangling; 0.3.1 refused it, and so does 0.4.0 (the owner's decision of 2nd
December 2026: fail safe). A cleaning, which removes no folder, takes
`link/` and `link/.` as POSIX resolves them (see
[How a cleaning works](#how-a-cleaning-works-and-why-it-differs-from-a-removal)). The parent of
the target is never listed, only searched, so a parent that this process
may search but not read (mode `111`) is opened for search alone, with
`O_SEARCH` on macOS and `O_PATH` on Linux, whose descriptor serves every
call made relative to it, its status and the reading back of its path; on
other Unix systems, where no such flag is to hand, it is refused, as
before 0.4.0. A cleaning inside such a folder works; a removal is refused
only because its parent cannot be written (`I/O error on 'p': Permission
denied (os error 13)`).

**The folders of the operating system and of installed software** are
refused as targets, and so is every folder inside one, by a removal and by
a cleaning alike (the owner's decision S2 of 2nd December 2026: refusing
only the root of the system left `clean-dir -r C:\Windows`, `clean-dir -r
"C:\Program Files"` and `clean-dir -r /usr` accepted, where the default
rules would delete the `desktop.ini` files that give system folders their
appearance, old `.tmp` files and the contents of programs' `__pycache__`
folders):

- **on Windows**, the folder of Windows as the system reports it
  (`GetSystemWindowsDirectoryW`) and as the variables `SystemRoot` and
  `windir` give it; `Program Files`, `Program Files (x86)`, `Program Files
  (Arm)` and `ProgramData` as the variables `ProgramFiles`,
  `ProgramFiles(x86)`, `ProgramFiles(Arm)`, `ProgramW6432`, `ProgramData`
  and `ALLUSERSPROFILE` give them; and those five by their standard names on
  the system's drive (the drive of the folder of Windows, else of
  `SystemRoot`, else of `windir`, else `SystemDrive`, else `C:`, in that
  order, never the drive of a variable of the programs' folders): the union
  of all of them;
- **on macOS**, `/System`, `/Library`, `/usr`, `/bin`, `/sbin`, `/private`,
  `/Applications`, `/opt` (MacPorts lives in `/opt/local`, as programs do
  in `Program Files` on Windows) and `/pkg` (a folder of Apple's that the
  system's firmlinks show at the root), except the users' temporary
  folders inside `/private`: `/private/tmp`, `/private/var/tmp` and
  `/private/var/folders`, and so `/tmp`, `/var/tmp` and `$TMPDIR`, which
  lead there, stay cleanable;
- **on Linux**, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`,
  `/libx32`, `/etc`, `/boot`, `/opt`, `/var`, `/proc`, `/sys`, `/dev` and
  `/run`, those that exist, except the folders inside them where people's
  files and volumes are: `/run/media` (removable volumes), `/run/user` (the
  users' runtime folders, where GNOME shows remote folders), `/var/home`
  and `/var/mnt` (the home folders and mounts of the image-based systems,
  such as Fedora Silverblue) and `/var/tmp` (the temporary folder kept
  across restarts), which stay cleanable with all that lies inside them;
- on any other platform, none;
- **on every platform, an installation of Windows wherever it lies**, told
  by its contents: a folder that holds a folder named `Windows` that holds
  a folder named `System32`, their names compared in ASCII case alone, since
  a volume from elsewhere may be case-sensitive or not (the owner's decision
  of 3rd December 2026, after a real dry run on a Parallels guest's drive,
  mounted at `/Volumes/[C] Windows 11` from
  `//user@localhost_prl.local.:51366/%5BC%5D%20Windows%2011`, a share that
  no rule of shares names). That root is refused as a target, as the root
  of the system is (`it is the root of an installation of Windows
  (/Volumes/[C] Windows 11), which holds its system; clean or remove a
  folder of your own inside it instead`), and so are its `Windows`,
  `Program Files`, `Program Files (x86)`, `Program Files (Arm)` and
  `ProgramData` and everything inside them, in any ASCII case, in the
  words of the folders of the system, naming the folder; its users'
  folders (`Users\…`) stay cleanable, as on Windows itself. This holds for
  a Windows drive mounted through a share of any name (Parallels, VMware
  Fusion, `C$`), WSL's `/mnt/c`, a partition of a computer that starts two
  systems, a disk from another computer, a share of any name on Windows,
  and, on Windows, another drive that holds a second installation
  (`D:\Windows\System32`), besides the running system's own. The target
  and every folder above it are looked at: one listing of each (bounded by
  the depth of the path), and of a `Windows` found in one; where a folder
  can be searched but not read, the usual spellings (`Windows`, `WINDOWS`,
  `windows`; `System32`, `SYSTEM32`, `system32`) are looked at instead. A
  walk passes by (a cleaning), or stops at (a removal, in the words of the
  root), a folder that is one, told from its entries, which it has listed
  already: nothing more is asked of the system but where an entry is named
  `Windows`, and then one opening and one listing of it, and one look at
  its `System32`. It fails closed where a `Windows` found cannot be opened,
  listed, or its `System32` looked at.

Home folders, other drives and mounted volumes stay cleanable. The target
is compared with these folders by **identity** (the device and the
identity on it, which a link, a firmlink, a bind mount or a `subst` drive
does not change) and by **canonical path**: the target itself, and then
every folder above it, from the path at which its opened parent really lies
(above), each examined by its path, its identity compared as well as its
path, so that a link to a folder inside one of them is refused as that
folder is. The first of them that is an excepted folder lets the target
be; the first that is one of the folders refuses it, naming that folder
(escaped as the programs print a path), with exit status 2: `it is a
folder of the operating system or of installed software (/usr), or lies
inside one; clean or remove a folder of your own instead`. A folder above
the target that cannot be examined refuses it too (`a folder above it
cannot be examined, so it cannot be shown to lie outside the folders of the
operating system and of installed software`): it fails closed; one that is
not there is compared by its path alone. A walk never enters a folder with
the identity of one of them: a removal that meets one stops, in the same
words, before anything is removed, and a cleaning passes it by, as it
passes an unsafe folder. The refusal comes before the target is listed.

A **root** given as the target (a drive, a volume, or a share, such as
`\\localhost\ADMIN$\`, which is the folder of Windows) is compared with
them as any target is, by its identity and its path (the second review of
0.4.0: a root never met them). Where the path above the target is not where
it lies:

- **a share of this computer.** A target reached through a share whose
  server is this computer (`localhost`, `127.0.0.1`, `::1`, `[::1]`,
  `0--1.ipv6-literal.net`, `.` or the computer's own name, from
  `COMPUTERNAME`, in any case), or through an administrative share that
  Windows itself makes, on any server (a drive's, such as `C$` or `D$`, or
  `ADMIN$`, `PRINT$` or `IPC$`, in any case), is refused on Windows,
  written plainly or verbatim (`\\?\UNC\`). A hidden share that people make
  on another server, whose name ends in `$` too (`\\nas\home$`, where an
  organisation keeps its home folders), is a share like any other, and is
  cleaned as one; through the shares that Windows makes, a cleaning would
  walk that server's own system drive or folder of Windows, which no
  comparison made here can recognise. The refusal reads `it is
  reached through a share of this computer, or an administrative share
  (\\localhost\ADMIN$); clean or remove it by its local path, on the
  computer that holds it, instead`;
- **a mounted share, on macOS and Linux.** A Mac or a Linux computer that
  mounts such a share sees an ordinary folder (`/Volumes/C$`, `/mnt/x`), at
  a path that names no share. A target on a share of this computer (its
  server one of the names above, or this computer's host name, or a name
  whose first label is the host name's, such as `desk-1.local` or
  `desk-1._smb._tcp.local` for `desk-1`) or on an administrative share of
  any server, mounted, is refused, as is a target below a folder that lies
  on one: on Linux by the mount of `/proc/self/mountinfo` with the device
  of the target (or of the folder above it), whose kind is the kernel's SMB
  client (`cifs` or `smb3`) and whose source (`//server/share`, a folder of
  the share after it) names the share; on macOS by the file system that
  `statfs` reports for it (`smbfs`, mounted from
  `//[domain;][user[:password]@]server/share`, percent escapes read back);
  and below the folders in which GNOME's gvfs (`/run/user/<uid>/gvfs`, a
  share as `smb-share:server=nas,share=c%24`) and KDE's kio-fuse (a share
  as `smb/<server>/<share>`) show the shares they have mounted, by the
  path. The refusal names the share and the mount, never the user or the
  password that the mount may record: `it lies on a share of this
  computer, or an administrative share (//nas/C$), mounted at /mnt/x;
  clean or remove it by its local path, on the computer that holds it,
  instead`. A walk never enters another file system, and so never a share
  mounted inside the tree; inside the folder of gvfs or kio-fuse, where
  every share is a folder of one file system, it passes by (a cleaning) or
  stops at (a removal) the folder of such a share. The check fails closed:
  where `statfs` cannot describe the file system that holds the target (as
  it may not on a share whose server has gone; a folder that is not there,
  which has no file system, is judged by its path alone, as the folders of
  the system judge it), the target is refused (`the
  file system that holds it cannot be examined, so it cannot be shown to
  lie outside a share of this computer, or an administrative share,
  mounted`), and so it is where the system describes an SMB share whose
  name cannot be read (`it lies on a mounted share of an SMB server that
  cannot be named, so it cannot be shown to be other than a share of this
  computer, or an administrative share`). On Linux, where the table cannot
  be read (no `/proc`), or holds no mount for the device, the kind of the
  file system is asked of `statfs` by its magic number (`f_type`:
  `CIFS_SUPER_MAGIC`, `SMB2_SUPER_MAGIC`, the old `SMB_SUPER_MAGIC`, or
  `FUSE_SUPER_MAGIC`): an SMB share is then refused, since which share
  cannot be told; another kind of file system is not; and on a FUSE file
  system a folder named as gvfs names a share's, or `smb/<server>/<share>`
  below a folder named as kio-fuse names its own (`kio-fuse-…`), is read
  from the path alone;
- **the data volume of macOS.** `/System/Volumes/Data` holds the folders
  that the system's firmlinks show at the root (`/Users`,
  `/Applications`, `/Library`, `/private/var` and others). A target below
  it, through a firmlinked folder (one with the same identity at the
  root), is judged by the path it mirrors, so that both paths have one
  answer: `/System/Volumes/Data/Users/me/x` as `/Users/me/x`, and
  `/System/Volumes/Data/Library/x` as `/Library/x`, refused naming
  `/Library`, where it was refused naming `/System` and `/Users/me/x`
  accepted; a folder of the data volume that the root does not show stays
  inside `/System`;
- **a bind mount of Linux.** A bind mount shows a folder of one file system
  at another path, so that the path above the target names none of the
  folders. Where the mount that holds the target (the one whose mount point
  is the longest that holds it, in `/proc/self/mountinfo`) shows a folder
  other than its file system's root, the path that the folder has on
  another mount of the same file system that shows a folder above it is
  judged as well (`mount --bind /usr/share /mnt/s`: `/mnt/s/x` is judged as
  `/usr/share/x`, and refused). Where no such mount shows it, a target on
  the device of one of the folders is refused, since where it lies cannot
  be told: `it lies, through a mount that shows a folder of its file
  system, on the file system of a folder of the operating system or of
  installed software (/usr), and where cannot be told, so it cannot be
  shown to lie outside it`.

What no comparison of paths or of the identities above the target can see
is not seen (see [Known limitations](#known-limitations)).

The invariant is that **nothing that is not junk is ever removed** — even if
the tree changes during the removal. On Unix every operation is made
relative to an open directory handle and never follows a symbolic link
(`openat`, `fstatat`, `unlinkat` with `O_NOFOLLOW`, the technique the Rust
standard library adopted after CVE-2022-21658). On Windows both libraries
do the same through directory handles, the Rust crate through one audited
module of system calls and the Python package through ctypes: every entry
is opened by its exact name relative to its folder's handle without
following a reparse point, every folder is listed through its own handle,
and each entry is examined and deleted through one handle that shares no
deletion, so that no other program can rename or delete it in between. So
replacing a directory with a link or a junction in mid-removal cannot
redirect the removal outside the tree. On a network share the server
resolves names by path, so there every entry opened must be the very object
its folder's listing identified (by its file ID), and a share whose
listings identify nothing (no file IDs, or only zeros) is refused. Each
directory opened is also compared with the status read before opening it,
so one replaced in between is refused. What no program can close on a live
Unix file system is the instant between the last look at an entry and its
removal, stated exactly. For each file the walk looks at the chain of
folders from the parent of the target down, then reads a `._NAME` where
its contents decide, then takes the file's status again with `fstatat`,
relative to its folder, and compares its identity and, for a file judged by
its age or its contents, its times; what remains is the interval between
that `fstatat` and the `unlinkat`, two consecutive system calls on the same
folder's descriptor. POSIX has no call that unlinks a name only if it still
names a given file, so a process that can write to the folder and renames
another file over the name in that interval has that file unlinked in its
place; and a folder moved out of the tree after the look at the chain has
the one entry being unlinked, which was judged junk, deleted where it went.
On Windows that instant does not exist for folders, which the removal pins
(against the programs that the server of a share holds to its sharing: see
above), and ends for an entry when the deletion opens it, after which it
cannot move.

A tree that does not change is removed all or nothing. What no program can
promise on a live file system is all-or-nothing in the face of *changes*:
if the tree changes, another program opens one of its entries in a way that
the removal cannot share, or the system refuses something that could not be
predicted, after removal has begun, some junk may already be gone. That is
reported as `Incomplete` (Rust), `IncompleteRemovalError` (Python) or exit
status 3, with the count of what was removed. Only a deletion that has taken
effect is counted: on a volume where a deletion waits for every program to
close the file, one that another program still holds is not counted, though
it goes when that program closes it.

**A removal stops at the first failure that its check could not foresee**,
as in 0.3, by the owner's decision 5 of 2nd December 2026: a tree that
cannot be removed whole need not be cleaned further, and a tree that is
changing under a removal is best left alone at once. A cleaning does the
opposite, deliberately (see the next section).

## How a cleaning works, and why it differs from a removal

`clean_dir` (`clean-dir`) removes the junk files of a directory and nothing
else: **no directory is ever removed**, the target included, even an empty
one (the owner's decision 2 of 2nd December 2026: "the directory structure
will be left intact, even empty directories").

> **Why `clean_dir` on a Mac keeps a `.DS_Store` beside files that stay.**
> A `.DS_Store` holds the view settings of its folder (icon positions, sort
> order, window size) and the Finder comments of the files and folders in
> it, and it is the only copy of those comments that the Finder reads. A
> second copy of each comment stays in the extended attribute
> `com.apple.metadata:kMDItemFinderComment` of its file, but the Finder
> does not read it: delete the `.DS_Store`, and the comments are gone from
> the Finder. So on a Mac a `.DS_Store` goes only once everything else in
> its folder is gone or is junk, and the folder holds no subfolder; a junk
> file whose deletion failed counts as junk, so the `.DS_Store` beside it
> goes, and the junk file stays, reported as a failure. **On every other
> platform, where only a Mac would read it, a `.DS_Store` is plain junk and
> always goes.** (The owner, asked whether a cleaning on a Mac should
> remove it anyway, as people moving files between platforms expect, kept
> the platform rule, with this cost known: Eclectic Light, "Finder comments
> worth avoiding", 6th November 2020, and a tested account on Apple's
> applescript-users list, February 2012, show the second copy that the
> Finder ignores.)

**The target** must be a directory, and is resolved and refused as a
removal resolves and refuses its target (a parent that may be searched but
not read included: see
[How a removal works](#how-a-removal-works-and-what-it-guarantees)), but
for a link given with a trailing separator: `clean-dir link/` and
`clean-dir link/.` (on Windows `link\` and `link\.` as well, a junction
included) clean the directory that the link leads to, as POSIX resolves
it, made canonical and judged by its own name, path and identity as any
target, and the link stays; `link` alone is refused as a link, and a link
that leads nowhere is not found. It is refused: a
folder listed as unsafe, in any ASCII spelling of its name or by a folder
pattern, or by its identity, and a folder inside one; and a folder of the
operating system or of installed software, or a folder inside one (exit
status 2; see
[How a removal works](#how-a-removal-works-and-what-it-guarantees)). A junk or describer
folder named as the target is judged entry by entry, like any other
folder: `clean-dir __pycache__` removes only the files in it whose own
names are junk. **Roots**,
which a removal refuses, since it opens its target through a parent that a
root does not have, are cleaned, opened directly: the root of another drive
(`E:\`, the USB stick that is the main use of `clean-dir` on Windows), of a
share (`\\server\share\`) or of a volume mounted without a folder, with the
rules that hold for any target (a share whose listings identify nothing is
refused, as a removal refuses it); a cleaning never removes its target, and
a root cannot be moved or renamed. **Only the root of the system is
refused** ("the root of the system cannot be cleaned; clean a folder inside
it instead"), where a recursive cleaning would sweep the operating system:
`/` on Unix, and on Windows the root of the drive that holds Windows, as the
system reports it (`GetSystemWindowsDirectoryW`, and the variable
`SystemDrive`), never a letter written into jetsam. It is recognised by its
spelling, in any form (`C:\`, `\\?\C:\`), and by its identity (a `subst`
drive of `C:\`, or the administrative share `\\localhost\C$\`, is the
same directory; a `subst` drive of a folder of `C:` is not), failing closed
where an identity cannot be read. A target below a parent is compared by
its identity too, with the root of the system and, on macOS, with the root
of the volume that holds the system's data, `/System/Volumes/Data` (which
holds `/Users`, `/Library` and `/private/var` behind the system's
firmlinks): a Linux bind mount of `/`, or that volume under any path, is
refused with exit status 2 ("it is the root of the system, or of the
volume that holds its data, under another path; clean a folder inside it
instead"). A root of the system whose identity cannot be had matches no
target there: every target lies below one, and refusing them all would
refuse every cleaning.

**Without `recursive`** each entry directly in the target is judged, and
junk files are removed; **no folder is entered**, junk folders included.

**With `recursive`** every folder in the tree is entered, except:

- folders listed as unsafe, in any ASCII spelling or by a pattern, which are
  never entered (not refused: the cleaning goes on beside them), unless
  they lie inside a junk folder (below);
- folders on another device or mount, which are never crossed into;
- symbolic links and junctions, which are never followed;
- a folder with the identity of a folder of the operating system or of
  installed software (see
  [How a removal works](#how-a-removal-works-and-what-it-guarantees)).

What is removed:

- in a **junk folder** (`__pycache__`, `.mypy_cache`, `.tox`) met below the
  target, every regular file, at any depth, whatever its name, but the
  companion (by its name) of a file or a folder on Windows' list of files
  to rename or delete at the next restart, which stays with it; and a
  folder named like an unsafe one inside it is entered and emptied like any
  other, as a removal takes it whole; **every folder stays**;
- elsewhere, a regular file that the judgement calls junk, by its name, its
  age (`.tmp`) and the unsafe option, as [How a name is
  decided](#how-a-name-is-decided) says;
- a **companion** (`._NAME`) once the file it accompanies is gone or is
  junk, and off macOS once nothing has touched it for ten minutes and it is
  read and holds no resource fork with content (see
  [The platform rule](#the-platform-rule)); a name that its own unsafe rules
  let go (an old `._report.tmp`) goes only so too. The companion of a
  **folder** stays, whatever the folder, since every folder stays in a
  cleaning (`._@eaDir` beside an `@eaDir`, `.___pycache__` beside a
  `__pycache__`), and so does the companion of a file or a folder on
  Windows' list of files to rename or delete at the next restart;
- a **describer** judged **whole** (the owner's decision 6): a `.DS_Store`
  on macOS only once every other entry of its folder is gone or junk (a
  junk file whose deletion failed counts as junk) **and the folder holds no
  subfolder**, since every subfolder stays, and may be described; a
  describer folder (`.AppleDouble`, `@eaDir`) that goes so is emptied of its
  files and kept, as a junk folder is, and one that does not is not
  entered.

Within each folder ordinary entries go first, then companions (every name
that the companion pattern `._*` matches, whatever its own rules say of it:
`._x.tmp` goes after `x.tmp`), then describers, each describer judged on a
fresh listing of its folder, and the folder's names listed once for all its
companions; the files removed are
reported in that order, depth first, in bytewise order of their names, and
`clean-dir` prints each as it goes, so that a cleaning interrupted
part-way has shown what it removed, and the count at the end. The cleaning
reuses the machinery of the removal, not a copy of it: the target
resolved, opened and refused alike; every entry examined relative to its
folder's handle or descriptor without following anything; every folder
opened relative to its parent, compared with what was examined (a folder
replaced in between is not entered, and is reported), and held (pinned, on
Windows) while it is walked; where folders are not pinned, the whole chain
from the parent of the target down is looked at before every deletion, so
that nothing is ever deleted in a folder that has left the tree, then a
`._NAME` that its contents may release is read, and then the file's status
is taken again immediately before its unlink and compared with the status
it was judged by, as in a removal; each deletion is a single unlink, bound
to the file examined (and for a `.tmp`, or a `._NAME` that was read, to
its times), with the same remaining interval on Unix (see
[How a removal works](#how-a-removal-works-and-what-it-guarantees)).

**On failure a cleaning carries on** (the owner's decision 3): every
deletion is a single unlink, so each file is removed or untouched, never
half-removed; a file that cannot be removed, a file that changed or was
replaced since it was judged (which stays), a folder that cannot be
examined, opened or listed, and a folder that moved or was replaced while
the cleaning was inside it (which is never entered again, and is reported
as "it was moved or replaced while it was being cleaned") are each
reported, and the cleaning goes on everywhere else. If the parent of the
target itself moved, the cleaning stops there, since nothing below it is
the cleaning's any more. If anything failed, the result is a failure that
holds what was removed and every failure, each with its path and cause:
`IncompleteClean` (Rust), `IncompleteCleanError` (Python), exit status 3
with every failure printed (`clean-dir`). This is the deliberate difference
from `remove_empty_dir`, which stops at the first failure that its check
could not foresee: a removal takes a tree all or nothing, and a tree that
cannot go whole need not be touched further, while a cleaning's whole
purpose is to remove what it can.

**The check** (`check_clean`, `clean-dir --dry-run`) walks the same way,
removes nothing (it opens, reads and closes: off macOS it reads the
`._NAME` files that their contents may release, as the cleaning would),
and reports what would be removed and every failure that can be foreseen:
a folder that this process may not write, reported in the system's own
words (`Permission denied`) before the system is asked whether an access
control list denies the deletion, so that a plain lack of permission is
never blamed on one; and the flags, sticky directories and access control
lists that the check of a removal predicts, and on Windows the refusals
that it predicts there.

## The hostile review of 30th November 2026

After version 0.2.0, a swarm of 103 hostile agents was set on the project:
five hunted bugs in the code, two tried to prove each safe rule wrong, four
searched for names the data lacked, and every finding, attack and candidate
was then checked by another agent that tried to refute it, reproducing it
where it could. The owner's standard for removing or downgrading a rule was
proof that deleting a match loses user data or damages a system.

- **Code:** 40 findings; 36 confirmed, 2 plausible, 2 refuted. All the
  confirmed and plausible ones are fixed: among them a companion removed
  while its file arrived (the removal now looks again), a Windows junction
  swapped in mid-removal that let the path-based backend delete files
  outside the tree (Windows now works through handles), unsafe folders
  reached under another spelling, mounts that appear between two looks,
  macOS access control lists, a panic on a closed pipe, digit grouping that
  did not follow CLDR, and tooling that could silently lose changes made to
  the data by hand.
- **Safe rules:** 20 attacks; 15 judged proved. `tmp`, `download`, `glh` and
  `lai` became unsafe; the open pattern `imgcache.*`, which matched source
  files such as `imgcache.js`, gave way to the three exact names Android
  writes; `._sync_*.db*` and `.__afs*` became unsafe guards. The proofs
  against `.DS_Store`, `.AppleDouble` and `@eaDir` — they can hold the only
  copy of metadata about the files beside them — led to describers rather
  than to unsafe rules, which would have made almost any folder a Mac has
  opened impossible to remove.
- **New names:** 225 candidates, 180 after merging duplicates, of which 176
  were added (82 extensions, 15 file names, 61 directory names and 18
  patterns); a candidate is safe only where every verifier agreed it was.
- **The Windows engines.** Both were rebuilt after the swarm had run, to
  close its finding about junctions, so they had a review of their own: four
  hostile reviewers, each engine seen as an attacker sees it and as its
  system calls behave, every finding put to a skeptic who reproduced it on a
  Windows 11 guest. 18 findings, all confirmed, all fixed: among them a
  folder whose name ends in a dot, which the Rust engine listed as its
  sibling (it now lists through the folder's handle), a folder moved out of
  the tree and then emptied where it went (both walks now check every
  folder's place), a renamed file deleted wherever it went (deletion now
  goes through one handle that nobody may move), the recycle-bin refusal
  decided on a second reading of the path, sharing violations that the
  check saw and ignored, and the named streams of folders. The reviewer of
  the Python engine's races was stopped by the safety filter of the model
  that ran it; a narrower parity check took its place and found two more
  defects, both fixed in both engines: a path longer than 260 characters
  that escaped the recycle-bin refusal, and the junction swap succeeding
  over a network share. The Rust engine now calls the Windows system itself,
  in one audited module, the only place where the crate allows unsafe code.
- **The final review.** Both engines then had a last hostile review, in
  which every finding was again put to a skeptic who reproduced it on the
  Windows 11 guest where it could: 40 findings, 33 confirmed, 6 plausible
  and 1 refuted. Every confirmed finding is fixed, in both libraries alike,
  and every plausible one that could be settled. Among them: a reader of
  one junk file, or a lister of one junk folder, holding an opportunistic
  lock that it never let go of, which stalled a removal part-way, for as
  long as it pleased, and kept Ctrl+C from reaching the Python package (the
  deletion is now made on a thread of its own, and cancelled after about a
  tenth of a second); a DLL loaded by a running program, which stopped a
  removal part-way with a refusal that did not say why (the removal now
  says that a running program has it loaded; for a while the check foresaw
  it by marking the entry for deletion and clearing the mark at once, which
  the focused review below showed could delete junk in a dry run, and
  which is gone); a file held open by another
  program on a network share, which stayed, marked for deletion, and was
  counted as removed; the parent of the target, never looked at, so that a
  tree moved into a Trash was emptied there; describers that went on one
  look at their folder; a companion judged by the name it was given rather
  than the name its folder stores; differences between the two libraries
  (the NT form of a path, names that are not valid UTF-16, the mount IDs of
  Linux before 5.8, which Windows codes foretell a refusal); tests that
  passed without staging what they claimed; and statements of this README
  that were not true. Two plausible findings could not be settled, having
  no server or file system to try them on (see
  [Known limitations](#known-limitations)): Samba's sharing, and Unicode
  case folding on Linux.
- **The focused review of the waits.** A last review looked at the thread
  that makes the deletions on Windows, and at the mark for deletion with
  which the check then foresaw loaded programs and opportunistic locks (it
  marked each entry and cleared the mark at once), in both libraries, its
  findings again put to a skeptic who reproduced them on the Windows 11
  guest. Over a network share, a session lost between a mark and its
  clearing made the server delete the junk file, in a dry run, and the
  check then waited for ever on a dead handle; a mark given up to its
  thread was left in effect when the program ended at once after reporting
  it; and Ctrl+C, which ends a Rust program at once, deleted the entry being
  checked. The owner decided that the check makes no disposition at all:
  it opens, reads and closes, and a dry run changes nothing, whatever
  happens to it; a loaded program, or a lock not let go of, is met by the
  removal instead (see [Known limitations](#known-limitations)). The other
  findings are fixed in both libraries: on a network share a deletion is
  now waited for five seconds before it is cancelled, not a tenth of one
  (a slow server was taken for another program's lock), and the time spent
  inside a cancellation, which over a share returns only once the server
  has answered, no longer counts towards giving a deletion up; in the
  Python package, one Ctrl+C inside the `threading.Event` through which the
  walk waited for its deletions could deadlock the walk and that thread, in
  every version from 3.11 to 3.14 (the walk now waits through no lock
  written in Python, and the test of interrupts now tries every instant of
  `threading` and `queue` that the walk reaches, which found the deadlock
  in the code before), and a second interrupt could close a handle that a
  deletion still used (it is now handed to that thread, which closes it
  once the deletion has answered). One finding was ruled out: a deletion
  that the system answers as cancelled is one that it did not carry out
  (of 3,000 races on NTFS between the cancellation of a deletion and its
  holder's letting go, the 1,391 deletions answered as cancelled all left
  the file unmarked, and through `\\localhost\C$` none of 150 was answered
  as cancelled at all).

## What systems write into folders by themselves

Operating systems and file managers write some files and folders into a
folder of their own accord, and these do not keep a folder from being
empty. Every one of them is in the data:

| Name                | Kind   | In jetsam                                                   |
|---------------------|--------|-------------------------------------------------------------|
| `.DS_Store`         | File   | file name, safe, a describer on macOS; plain junk on every other platform ([The platform rule](#the-platform-rule)) |
| `.directory`        | File   | file name, safe                                             |
| `Thumbs.db`         | File   | file name, safe                                             |
| `ehthumbs.db`       | File   | file name, safe                                             |
| `ehthumbs_vista.db` | File   | file name, safe                                             |
| `._<name>`          | File   | companion pattern `._*`, safe once `<name>` is gone or junk; off macOS also beside `<name>`, if it is read with certainty, holds no resource fork with content and has been left alone for ten minutes |
| `.AppleDouble`      | Folder | directory name, safe, a describer: removed whole by a removal; emptied and kept by a cleaning, once nothing beside it may be described |
| `@eaDir`            | Folder | directory name, safe, a describer: removed whole by a removal; emptied and kept by a cleaning, once nothing beside it may be described |

None of these names counts in any other form — a link, or a file named
like a folder — and a companion counts only once its own file is gone or
is junk itself, which deleting its companion with it cannot harm (off
macOS, a `._<name>` that holds no resource fork goes even beside its file,
once it has been left alone for ten minutes).

Other names that turn up in folders are **not** junk by default: an
editor's backup `<name>~` and swap file `.<name>.swp`, which may hold the
only copy of a version or of unsaved work (with
[the unsafe option](#the-unsafe-option) a backup whose name has an
extension before the tilde, such as `report.txt~`, goes, but `Makefile~`,
which no rule names, and a `.<name>.swp` stay even then, and so does the
undo history `.<name>.un~` that Vim keeps), logs such as `npm-debug.log`,
`Icon` followed by a carriage return (a folder's custom icon on macOS),
`.LSOverride`, `.Trashes` and `.Spotlight-V100`. Two names need a word of
their own, **by decision of the project owner**:

- **`desktop.ini` is safe**, as in the original brief: deleting it only
  resets how Explorer shows the folder, although that can be a setting a
  person chose for it, such as its icon;
- **`__MACOSX` has no rule.** Its files are companions of the files that an
  archive unpacked into the folder *above* it, so judged against their
  neighbours inside `__MACOSX` they look orphaned, and a `__MACOSX` folder
  holding only them is removed. The hostile review showed what that can
  cost: a classic Mac font suitcase, whose data fork is empty, exists only
  in its `._` file once the archive is deleted, and removing
  `unpacked/__MACOSX` on its own removed the only copy of the font.
  Removing a tree that also holds the unpacked files is refused anyway
  (those files are not junk). Adding `__MACOSX` as an unsafe folder rule
  would change this.

Some tools keep folders named `.trash`, into which whatever would be
deleted is moved instead, renamed `<name>.<YYYYMMDDTHHMMSS>`, so that it
may still be restored. Since 0.3.1 jetsam refuses such a folder
wherever it meets one, as the unsafe `.Trash` in another case, so a
recursive removal of a project never takes its `.trash` folder with it
(0.3.0 refused one named as the target, but removed one met inside a tree
that held nothing but junk), and a recursive cleaning never enters it. By decision of the project owner it has no
rule of its own: the refusal quotes the note of `.Trash`.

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
│   ├── matching.rs           extensions and patterns (shared with build.rs)
│   ├── data.rs               the rule types and the generated tables
│   ├── options.rs            Options
│   ├── age.rs                the age of a file (since its last modification)
│   ├── pending.rs            Windows' list of reboot operations, never junk
│   ├── appledouble.rs        the reading of an AppleDouble file, pure
│   ├── is_junk.rs            classification of names and files; companions,
│   │                         describers, ages, the platform rule
│   ├── error.rs              JetsamError and NonJunkReason
│   ├── remove_empty.rs       remove_empty_dir, check_removable, RemoveOutcome
│   ├── clean.rs              clean_dir, check_clean, CleanOutcome
│   ├── tests.rs              the conformance tests, under every platform
│   ├── remove_empty/
│   │   ├── walk.rs           the two-phase algorithm, written once
│   │   ├── clean.rs          the cleaning, with the machinery of walk.rs
│   │   ├── backend.rs        the Backend trait and the prediction of refusals
│   │   ├── fd.rs             Unix backend: directory handles (rustix)
│   │   ├── windows.rs        Windows backend: directory handles
│   │   ├── windows/system.rs the system calls, the only unsafe code (audited)
│   │   ├── windows_info.rs   Windows decisions, pure and tested everywhere
│   │   ├── portable.rs       path backend: the tests, and other platforms
│   │   └── tests.rs          fault-injection tests against every backend
│   ├── cli.rs                shared support of the programs (hidden)
│   └── bin/                  is-junk-file.rs, remove-empty-dir.rs, clean-dir.rs
├── tests/                    Rust integration and CLI tests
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
├── .github/                  the test pipeline and Dependabot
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
   jetsam: classify, remove,  ◄── same results ──►  junk_cleaner: classify,
   clean                                                     remove, clean
            ▲                                                   ▲
            └────────── src/tests.rs ── one specification ── test_conformance.py
```

The data is validated twice, by two independent implementations of one
schema, and both must accept it: the Rust build fails on any defect, naming
the entry, and the Python package refuses to import. The conformance file
then holds both implementations to the same observable behaviour: 115 file
names, 31 folder names, 55 files beside their neighbours, 68 removals and
50 cleanings, each judged as on macOS and as on every other platform unless
it names one, with the unsafe option and the age of its files where it
gives them (`age-hours`), judged a number of minutes later where the quiet
period of a `._NAME` matters (`minutes-later`: every time of every file of
the case, its change and creation times included, is then that much older;
7 cases), with the entries that an injected list of reboot operations
names (`listed`), and with the bytes of the files whose contents matter
(the AppleDouble files of the platform rule) in hexadecimal (`contents`).

## The data, and how to contribute to it

The data files use **schema version 5**, which fails closed: every key is
required except `note`, unknown keys are errors, `safe` has no default, and
an entry marked `safe = false` must say why in its `note`. Both libraries
refuse a file of any other version, those of 0.3.1 (version 4) and before
included, rather than misread it.

Version 5 adds, with the words in which both validators refuse each misuse:

- `overridable`, required on every unsafe *file* rule (true or false, with
  no default) and refused on a safe rule and on every folder rule: whether
  the only risk of deleting what the rule matches is the loss of a
  temporary or backup copy (see [The unsafe option](#the-unsafe-option));
- `junk-after-hours` and `overridable-after-hours`, optional, on an unsafe
  file rule that is not overridable alone: positive whole numbers of hours,
  the second smaller than the first, after which a file the rule matches is
  junk without, and with, the unsafe option (only `tmp` has them: see
  [Files judged by their age](#files-judged-by-their-age));
- `protected-on = "macos"`, on a companion or describer rule alone: the
  rule keeps its protection on that platform only, and is plain junk on
  every other (`.DS_Store` and `._*`);
- `fork-check = "appledouble"`, on a companion rule that names
  `protected-on` alone: where the protection does not apply, a file the
  rule matches is still kept if reading it finds a resource fork with
  content (`._*`; see [The platform rule](#the-platform-rule)).

- `data/extensions.toml` — `[[entry]]` tables with `ext`, `category`,
  `safe`, `overridable` when unsafe, the keys of age where they apply, and
  `note`;
- `data/filenames.toml` — exact file names (`[[entry]]`, keyed by `name`)
  and exact folder names (`[[directory]]`, keyed by `name`), each with the
  required `describer`; patterns for file names (`[[pattern]]`, keyed by
  `glob`, with the required `companion`); and, since version 4, patterns
  for folder names (`[[directory-pattern]]`, keyed by `glob`, with
  `category`, `safe` and `note` and no flag), which must be unsafe
  (`safe = false`, and so with a `note`): a safe one would remove the
  folders it matches whole, by pattern, which is a separate decision for
  the project owner, so both libraries refuse it.

Categories are `temp`, `backup`, `cache`, `lock`, `crash`, `os-metadata`,
`download` and `build-artifact`. Extensions are lower-case ASCII (`a-z`,
`0-9`, `-`, `_`); patterns of both kinds use only `*`, need at least two
other characters, and reserve `?`, `[` and `]`; a companion pattern is a
prefix followed by a single final `*`. An unsafe folder name, and every
folder pattern, match without regard to ASCII case (see
[How a name is decided](#how-a-name-is-decided)); of two unsafe folder names
that differ only in case, the first in the file decides. Across the tables,
the build refuses a companion or a describer that is not safe; a safe exact
file name that an unsafe pattern or extension also matches; and a safe
exact folder name that an unsafe folder name equals, or an unsafe folder
pattern matches, without regard to ASCII case (it would make junk of one
spelling of a folder that is unsafe in every other).

To add or change a rule:

1. Research **every** common meaning of the name, not only the junk one, and
   decide `safe` by the policy above; when in doubt, `safe = false`.
2. For an extension, record the change in `.agent/notes/extension-research`
   — a `[[decision]]` in `decisions.toml`, or an entry in a research file
   for a new extension; whether an unsafe extension is overridable, and its
   thresholds of age, in `overridable.toml`, one review line per extension
   — and run `.agent/scripts/assemble-extensions.py`, which rebuilds
   `data/extensions.toml` from the notes and refuses to overwrite a change
   made by hand that the notes do not hold (`--check` reports whether the
   data is exactly what the notes produce). For a file
   name, folder name, pattern or folder pattern, edit `data/filenames.toml`.
   Give each entry
   a one-line note naming the program behind it and, if it is unsafe, the
   reason; add a conformance case if it changes how names are decided.
3. Run `scripts/sync-data`, which validates the data with the Rust build
   script before copying anything into the Python package, validates it
   again there, reports how many rules of each kind the package accepts
   and how many of them are overridable,
   never rewrites `Cargo.lock`, and keeps every copy it replaces in
   `.trash`.
4. Run `make check`.

The research behind the 247 extensions — the meanings found, the evidence
and the confidence of each, from the 150 of the brief to the 97 added after
the hostile review — is kept in `.agent/notes/extension-research`, with the
decisions taken in review (`decisions.toml`) and the head of the file
(`header.toml`).

## Platforms

| Platform | Rust crate | Python package |
|----------|------------|----------------|
| macOS    | tested (Apple silicon): every test, every gate | tested (Apple silicon): every test, 100% coverage |
| Linux    | tested by the pipeline (Ubuntu): every test | tested by the pipeline on Python 3.11 to 3.14 |
| Windows  | tested on Windows 11 (ARM64, NTFS, Defender on): every test, the junction attack locally and over SMB (`\\localhost\C$`), the link tests as SYSTEM; by the pipeline (x86-64) with complete coverage; handle-based backend (`windows-sys`, one audited module) | tested on Windows 11 (ARM64, Python 3.13): every test with 100% coverage, the junction attack locally and over SMB, the link tests as SYSTEM; by the pipeline on Python 3.11 to 3.14; handle-based backend (ctypes) |

The pipeline runs every Rust test on Linux, macOS and Windows with Rust 1.89
and the current stable Rust, and every Python test on the three systems
with Python 3.11, 3.12, 3.13 and 3.14 (see
[Continuous integration](#continuous-integration)).

What 0.4.0 adds to the Windows engines — the times read through each
entry's handle and compared again through the deleting handle (for `.tmp`
by age), the deletions so bound that share reading alone, the reading of a
`._NAME` through the engine, the list of reboot operations read from the
registry, and the cleaning walk through the handle-based backend — has run
on Windows itself, every test of both libraries, on the Windows 11 guest
(ARM64) and in the pipeline (x86-64), as the rest of the engines has, and
its pure decisions (`windows_info.rs`, and the Python package's in-memory
model of the Windows system) are tested on every platform besides.

## Development

Requirements: the current stable Rust (1.100 or later; `make toolchain`
checks it), because rustfmt, Clippy and rustdoc change between releases and
the gates are verified with one; the Rust 1.89 toolchain
(`rustup toolchain install 1.89 --profile minimal`) for `make msrv`, which
verifies that the crate builds and passes its tests on its minimum supported
Rust; Python 3.11 or later; and `cargo-llvm-cov` for coverage. Install the
Python package with its tools: `python3 -m pip install -e 'python[dev]'`.

| Target                     | What it does |
|----------------------------|--------------|
| `make check`               | every gate below, in this order: `toolchain`, `check-data`, `fmt-check`, `lint`, `test`, `coverage`, `doc`, `msrv`, `publish-check`; what a release must pass |
| `make toolchain`           | fails unless cargo is Rust 1.100 (current stable) or later |
| `make test`                | both test suites, as counted on 3rd December 2026 (macOS on the Mac; Linux and Windows by the pipeline). Rust: 454 tests on macOS, 449 on Linux and 478 on Windows, where 1 more is ignored because another test runs it as a separate program that holds a file open. Python: 2,572 pass on macOS, 2,550 on Linux and 2,589 on Windows; each platform skips the tests written for another (117, 139 and 68) |
| `make coverage`            | coverage of both, each with a floor: Rust fails if any line is run by no test; Python fails below 100% of statements and branches |
| `make lint`                | Clippy (pedantic, warnings as errors, with and without the `cli` feature), ruff, mypy (strict) |
| `make fmt` / `fmt-check`   | rustfmt and ruff format |
| `make doc`                 | the Rust documentation, private items included, warnings as errors |
| `make msrv`                | builds the library without `cli` and runs every test with Rust 1.89, through rustup |
| `make data` / `check-data` | `scripts/sync-data`, or its `--check` |
| `make publish-check`       | `cargo publish --dry-run`, in its own target directory |

Pass `PYTHON=/path/to/python3` to use a particular interpreter and
`CARGO='cargo +toolchain'` a particular cargo; both reach `scripts/sync-data`
too. The cargo commands of the gates run with `--locked`, so no gate
rewrites `Cargo.lock` and a stale one fails the gate (pass `LOCKED=` to let
cargo update it).

Documentation is complete by construction: Rust's `missing_docs` and
Clippy's `missing_docs_in_private_items` reject any undocumented item, and
`python/tests/test_documentation.py` rejects any Python module, class,
function or method without a docstring, private and nested ones included.
Coverage is complete too, on every platform the pipeline tests: every Rust
line is run by a test, as `cargo llvm-cov --show-missing-lines` counts them
(each source line once), and Python's statements and branches are covered
in full. `make check` measures macOS; the pipeline measures Linux and
Windows too, so that code only those platforms compile or run (the mount
IDs of Linux, both Windows backends) is measured where it runs. In Python,
a line that only some platforms run says so with a marker,
`# pragma: <platform> only` or `# pragma: not <platform>`, which the
coverage plugin `python/tests/coverage_platforms.py` turns into exclusions
on the other platforms.

The crate denies `unsafe` code everywhere but in one Windows module,
`src/remove_empty/windows/system.rs`, where each unsafe block makes one
system call and carries a `SAFETY` argument that proves its preconditions
(Clippy's `undocumented_unsafe_blocks` and `multiple_unsafe_ops_per_block`
reject any other); every decision on what those calls return is taken in
`windows_info.rs`, in pure functions tested on every platform. Since a
crate-wide `forbid` admits no exception, the limit to one module is enforced
by a test, `tests/unsafe_policy.rs`, which fails if any other Rust source of
the package (every `.rs` file in its folder, hidden folders and `target/`
aside), or the tables that the build script generates, holds unsafe code or
an attribute allowing it; if a module named by `#[path]`, or code pulled in
by `include!`, is anything it does not read; or if the manifest loosens the
lints. Two of the unsafe blocks exist for the tests alone (compiled only
for them): the request of an opportunistic lock, and the loading of a DLL,
with which the tests stage, on the real system, another program that holds
a file. The Python package calls the Windows system through ctypes.

The digit grouping of the programs comes from a table derived from CLDR 48
through ICU; `.agent/scripts/cldr-grouping` holds the programs that derive
it and check it against ICU for 353,586 locale names, so that a later CLDR
release can be applied by running them again.

## Continuous integration

`.github/workflows/tests.yml` runs on every push and pull request, by hand,
and once a week (so that a new Rust or Python release, or a new Clippy lint,
that breaks the build is found even when nothing is committed):

- **Rust** on Ubuntu, macOS and Windows, each with Rust 1.89 and the current
  stable Rust: every test, with and without the command-line programs, and
  Clippy with warnings as errors on the stable runs; on Ubuntu and Windows
  the stable runs also measure coverage, and fail if any line is run by no
  test (macOS is measured by `make check`). A Windows test that cannot
  stage its case (a symbolic link without the privilege to create one, a
  network share that cannot be reached, a volume without short 8.3 names)
  fails, unless the environment variable `JETSAM_ALLOW_SKIP` names the case
  (`links`, `smb`, `short-names`), when it says on its standard error that
  it skipped it. The pipeline names none: its Windows runner reaches its own
  administrative share (`\\localhost\C$`) and makes short names, so the
  tests of the network-share and short-name protections run there in both
  languages, and a green run proves them (the Python tests skip a case they
  cannot stage with `pytest.skip`, which `pytest -ra` lists by reason);
- **Python** on the same three systems with Python 3.11, 3.12, 3.13 and
  3.14: every test with coverage, which must be 100% of statements and
  branches on each, and mypy in strict mode;
- **`make check`** on macOS, every gate in order, then Clippy for the Linux
  and Windows targets.

GitHub's macOS runners are often all busy, and GitHub cancels a job that
no runner takes within some fifteen minutes, without running it. A second
workflow, `.github/workflows/retry-stranded.yml`, then runs such jobs again,
after a pause of five minutes, for up to twelve attempts (some four hours):
the pipeline may take hours, but it does not stay red for want of a runner.
It retries only when every job that did not succeed is one that no runner
took, so a job that ran and failed is never retried, and a run cancelled
because a newer push replaced it is not either.

The jobs only read the repository. Every action is pinned to a full commit
hash, with its version in a comment beside it: a tag can be moved to other
code after the fact, a commit cannot. Dependabot (`.github/dependabot.yml`)
proposes updates every Monday morning, London time — the actions in one
weekly pull request, the Rust dependencies' minor and patch releases in
another, and each major release on its own — and the pipeline tests each
one, the minimum supported Rust included.

## Changes

### 0.4.0 (3rd December 2026)

#### What is deleted by default changes

**With no option set, 0.4.0 deletes files that 0.3.x kept, and keeps files
that 0.3.x deleted.** No call breaks in Python; in Rust the way the options
are passed changes, and a `match` on `NameVerdict` needs a wildcard arm
(below). Anyone whose scripts defer to jetsam or junk-cleaner should read
this before upgrading.

**Deleted by default now, which 0.3.x kept:**

- **`.tmp` files not modified for more than 30 days** (their age is the
  time since their last modification, the owner's decision 15). So
  `remove_empty_dir` (`remove-empty-dir`) now removes folders that it used
  to refuse because of an old `.tmp` file in them, and `is_junk_file`
  answers `true` for such a file. On Windows a file on the system's list
  of files to rename or delete at the next restart is never junk, and
  while that list cannot be read an age is reckoned from the newest of a
  file's modification, change and creation times. A companion whose own
  name is an old `.tmp` (`._report.tmp`) goes only once it is released as
  a companion too: its `report.tmp` gone or junk, or, off macOS, its
  contents read as below.
- **Off macOS** (Linux, Windows and every other platform):
  - **a `.DS_Store` beside files that stay**, which 0.3.x kept as long as
    anything else was in its folder;
  - **a `._NAME` that holds no resource fork with content, beside the file
    `NAME` that it accompanies**, once nothing has touched it for ten
    minutes. It must be read with certainty: an AppleDouble file every
    byte of which its entries claim, its fork the last entry, and whose
    list of extended attributes, read only at offset 50 in the first of
    exactly two entries, names no resource fork. One with a resource fork,
    one touched in the last ten minutes, one that cannot be read with
    certainty, and the companion of a file or a folder on Windows' list of
    reboot operations are still kept.

  `is_junk_file` and `classify` answer that they are junk, a removal takes
  them with their folder, and a cleaning removes them. On macOS nothing
  changes for them.

**Kept by default now, which 0.3.x deleted:**

- **`*.!ut`, `*.!bt` and `*.bc!`**, the partial downloads of uTorrent,
  BitTorrent and BitComet, which may be the only copy of what was fetched
  from a swarm that has died (they go with the unsafe option, as those of
  qBittorrent, `*.!qB`, do; the owner's decision 13 of 2nd December 2026);
- **anything inside a folder whose name matches `*.inprogress`**, in any
  ASCII case, where Time Machine writes the backup in progress on an APFS
  backup disk: a removal that meets such a folder stops, a cleaning never
  enters it, and both refuse it, or a folder inside it, as the target (the
  owner's decision 12 of 2nd December 2026);
- **on Windows, any file named in the system's list of files to rename or
  delete at the next restart**, or lying inside a folder named there,
  whatever its name (a staged `setup.temp` included), and its companion:
  `is_junk_file` answers `false`, `classify` `PendingReboot`, a removal
  that meets one stops, and a cleaning keeps it.

**Refused now, which 0.3.x accepted:** the folders of the operating system
and of installed software, and every folder inside one, as the target of a
removal or a cleaning (the owner's decision S2 of 2nd December 2026; the
lists are in [How a removal works](#how-a-removal-works-and-what-it-guarantees)):
`C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)` and
`C:\ProgramData` (as Windows and its environment name them), `/usr`,
`/opt`, `/Library`, `/Applications` and `/private` on macOS (but for the
users' temporary folders), `/usr`, `/etc`, `/var` and the rest on Linux. 0.3.x
refused only `/` and the root of the drive of Windows, and only for a
cleaning; `clean-dir -r /usr` would have deleted old `.tmp` files and the
contents of programs' `__pycache__` folders. The refusal is an I/O error
(exit status 2), as the root's; a walk never enters such a folder either.

**With the unsafe option** (`--unsafe`, `Options::allow_unsafe`,
`unsafe=True`) **more goes**: the files that the 37 overridable rules alone
match (backups, editor and swap copies, the configuration copies of
package managers, the partial downloads of torrent clients `*.!qB`,
`*.!ut`, `*.!bt` and `*.bc!`), and `.tmp` files not modified for more than
2 days. Not Vim's undo history `.NAME.un~`, which the overridable `*.*~`
matches but the new pattern `*.un~` keeps, option or not; a companion that
the option lets go by its own name (`._Makefile~`) goes only if it is
released as a companion too; and on Windows, while the list of reboot
operations cannot be read, the option is suspended.

**To keep the behaviour of 0.3.x**, pin the version: `junk-cleaner<0.4`
for Python, `jetsam = "0.3"` for Rust.

#### The hostile review of 0.4.0

Before its release, the project owner had 0.4.0 attacked by six independent
reviewers, each given the code and a target rather than the conclusions of
the work it attacked: the judgements of names and files; the cleaning walk
of the Rust crate; the Python package; the Windows engines, by reading; the
reader of AppleDouble files; and the promises, this README and the help
held against the behaviour. They worked in throwaway folders alone. An
independent sceptic then re-examined every critical and major finding,
writing reproductions of its own, and refuted none.

**What held:** no folder was ever removed by a cleaning; no unsafe folder
was entered, in any spelling or by pattern, on case-insensitive and
case-sensitive volumes; no mount point was crossed; folders moved out of a
tree, moved into `.Trashes`, or replaced by links while 20,000 to 50,000
files were cleaned were detected and reported every time, and nothing
outside the tree was deleted beyond the one-entry window of Unix stated in
[How a removal works](#how-a-removal-works-and-what-it-guarantees); the two
libraries agreed on 9,919,033 judgements of names and 700 random trees,
and the Python package with the Rust programs on 1,520 random trees on
APFS, case-sensitive APFS and FAT32; the AppleDouble reader neither
panicked, nor raised, nor disagreed with its twin on 53,200,000 random
inputs in Rust, 3,000,000 compared with Python and 1,000,000 in Python
alone, and its placeholder is byte for byte Samba's and Apple's empty
resource map; and the safety argument of every block of the crate's unsafe
code held (two of its comments were narrowed: below).

**What was found, and is fixed:**

- **Companions.** A `._NAME` whose own name an unsafe rule let go (an old
  `._report.tmp`; with the unsafe option a `._Makefile~`) was deleted
  beside a file that stayed, and with it that file's Finder tags (shown on
  exFAT), Finder information or resource fork; off macOS the companion of a
  file on Windows' list of reboot operations was deleted when it held no
  fork. Now both its own rules and its companion must release it, and the
  companion of a listed file stays, unread.
- **The AppleDouble reader.** Bytes after the last entry were ignored,
  though Samba writes the bytes of a fork before their length, so a fork
  being written was taken for none; an attribute `com.apple.ResourceFork`,
  which `dot_clean` restores as the fork, was ignored; and Samba writes the
  header of a new `._NAME` before its fork. Now every byte of the file must
  belong to an entry that carries bytes, its fork the last entry (save
  Samba's own leftover), its attributes, read only at offset 50 in the
  first of exactly two entries, must name no fork, and the owner set a
  quiet period of ten minutes.
- **The list of reboot operations of Windows.** The markers that current
  Windows writes before its entries (`*1`, which `MoveFileEx` itself
  writes on Windows 10 22H2 and Windows 11) and the forms `\DosDevices\`
  and `\Device\…` were not recognised, and an entry not recognised was
  taken to name nothing, so the protection was probably inactive on every
  up-to-date system; the second value, `PendingFileRenameOperations2`, was
  not read; and the Rust crate gave up on a list larger than 256 KiB. Now
  every marker is stripped and every form resolved, both values are read
  at any size up to 64 MiB, and an entry that cannot be resolved makes the
  list unreadable, which makes ages the newest time and suspends the
  unsafe option.
- **Deletions on Windows.** FAT, exFAT, ReFS and NTFS before Windows 10
  1809 change a file's modification time only when the handle that writes
  it closes, so a `.tmp` being written could look old and pass the look at
  its deletion; now a deletion judged by age or contents shares no
  writing, and a file open for writing is kept. Besides: impossible times
  (at or before 1601) are unknown times, and a deletion bound to times
  keeps a file of which none is known; the classification takes its times
  from the engine, as a removal does; an empty `SystemDrive` names no root;
  a walk abandons at most three waits on other programs; and two safety
  comments claimed more than Microsoft documents.
- **The root of the system.** On Unix only `/` as spelled was refused, so
  macOS's data volume (`/System/Volumes/Data`, with `/Users`, `/Library`
  and `/private/var`) and a Linux bind mount of `/` could be cleaned
  recursively; both are now refused by their identity.
- **Races on Unix.** A cleaning re-checked neither the age nor the identity
  of a file at its unlink, and a race of renames deleted a young `.tmp` in
  29 of 200 trials; now each file's status is taken again immediately
  before its unlink, and the interval that remains is stated.
- **Cost.** Each companion listed its whole folder again, so 8,000 pairs
  took some 90 seconds, and 50,000 an hour; now each folder is listed once.
- **The Python package.** A `str` path holding a lone surrogate raised
  `UnicodeEncodeError` (now `False`, or `EINVAL` from `classify`); an
  interrupt at some instants lost a directory's descriptor, in about one
  interrupted walk in ten under real signals (none in 19,078 interrupted
  runs on Python 3.11 to 3.14 since); and on macOS a path deeper than
  1,024 bytes was reported as a full disk.
- **The data.** The overridable editor backup `*.*~` matched the
  persistent undo history of Vim, `.NAME.un~`; the new pattern `*.un~`
  keeps it.
- **The programs.** A name holding control characters was printed as it is,
  and could forge lines of the output or drive the terminal (now escaped,
  reversibly); `clean-dir` printed nothing until the end (now each file as
  it goes); a folder that moved during a cleaning was reported in the words
  of a removal, and a dry run blamed a plain lack of permission on an
  access control list; a target whose parent may be searched but not read
  was refused, and so was a link given to `clean-dir` with a trailing `/`
  (a removal still refuses it as a link).
- **The documentation.** Absolute statements that the code's own exceptions
  contradicted (unsafe folders never entered, unsafe names never junk, an
  age still described by the rule it replaced), `NAME~` promised as junk
  with `--unsafe`, what is read of a `._NAME`, what survives pickling, this
  entry naming one Rust break of two, and stale wording.
- **Documented, not mitigated**, by the owner's decision: cleaning another
  system's Windows disk (see [Known limitations](#known-limitations)).

#### The second review of 0.4.0

A second hostile review, of the fixes of the first, on 3rd December 2026;
every finding is fixed in both libraries, and so are two defects more that
the pipeline's runs of the fixes on Windows showed. Of the target, the
folders of the system and the programs' output:

- **The folders of the system (S2).** A root given as the target (a drive,
  a volume or a share: `\\localhost\ADMIN$\` is the folder of Windows)
  never met them, and `clean-dir -r \\localhost\ADMIN$\` cleaned the
  folder of Windows; now a root is compared with them as any target is, and
  a target reached through a share of this computer, or through an
  administrative share that Windows makes on any server (a drive's,
  `ADMIN$`, `PRINT$`, `IPC$`; not a hidden share such as `home$`), is
  refused, to be cleaned by its local path; so, on macOS and Linux, is a
  target on such a share mounted (`/Volumes/C$`, `/mnt/x`, or a share in
  the folder of gvfs or kio-fuse), told by the kernel's mount table on
  Linux and by `statfs` on macOS, the refusal naming the share and the
  mount but never a user or a password (the owner's decision of 3rd
  December 2026), and a walk passes by, or stops at, the folder of such a
  share that gvfs or kio-fuse shows; the check fails closed where the
  system cannot describe the file system, or names an SMB share without its
  name (on Linux without the table, by `statfs`'s magic number). An
  installation of Windows wherever it lies (a folder holding
  `Windows\System32`: a Windows drive mounted under any name, `/mnt/c`, a
  second drive on Windows) now has its root, and its `Windows`, `Program
  Files` and `ProgramData` folders, refused as the system's are, its users'
  folders cleanable, and a walk passes by or stops at such a root (the
  owner's decision of 3rd December 2026, after a dry run on a Parallels
  guest's drive would have removed `desktop.ini` from `Windows\Fonts`). The
  folders above the target were compared by their paths alone, so a link to
  a folder inside one was accepted; now each is compared by its identity as
  well, and on Linux a target that a bind mount shows is judged where its
  folder lies (`/proc/self/mountinfo`), and refused where that cannot be
  told on the device of one of the folders. On macOS
  `/System/Volumes/Data/Users/x` was refused as inside `/System` while
  `/Users/x`, the same folder, was accepted; now a path through a
  firmlinked folder is judged by the path it mirrors. Linux now excepts
  `/run/media`, `/run/user`, `/var/home`, `/var/mnt` and `/var/tmp`, where
  people's files and volumes are; macOS adds `/pkg`; Windows adds `Program
  Files (Arm)`. The standard folders of Windows now stand on the drive of
  the folder of Windows, else of `SystemRoot`, else of `windir`, else
  `SystemDrive`, as documented (a variable of the programs' folders could
  decide it). The refusal names its folder escaped, as a path is printed,
  and the Python package refuses before it lists the target, as the crate
  does. HFS+ directory hard links are documented as not seen.
- **Interrupts.** An interrupted `clean-dir` lost the line of its last
  removal about one time in two (no signal was handled). The programs now
  handle SIGINT (Ctrl+C on Windows too), SIGTERM and SIGHUP by setting a
  flag, through the crate `signal-hook` 0.4.6 (an optional dependency of
  the `cli` feature, without its default features: the established crate,
  which tokio and crossterm build on, and which keeps the one call that
  needs unsafe code inside itself, so that jetsam's code stays free of
  it); the walk stops between two removals, every removal made is printed,
  the count is printed, and the program exits with 128 and the signal's
  number (130, 143, 129).
- **Printed paths.** The line and paragraph separators U+2028 and U+2029
  and the bidirectional controls (U+061C, U+200E, U+200F, U+202A to
  U+202E, U+2066 to U+2069) are now escaped as `\u{…}`, as NEL (U+0085)
  and the other controls were, so that no name can break a line for a
  reader of Unicode lines or reorder what a terminal shows.
- **The two libraries alike.** `/System/Volumes/Data/Users/..` was refused
  as the data volume by the crate and as the root of the system by the
  Python package, which read the path back through `F_GETPATH` (which
  gives a folder of the data volume by its firmlinked path); now both say
  the data volume. A link to a file given with a trailing separator
  (`link/`) is now "not a directory", never "path does not exist". A
  target given from a current folder deeper than macOS can report is now
  refused in both libraries in the words of the deep path, with
  `ENAMETOOLONG`, not as a parent that cannot be located.
- **Python.** `find_extension`, `find_filename` and `find_directory` raised
  `UnicodeEncodeError` for a name holding a lone surrogate; now they take
  it as `classify_name` does. A `TimeoutError` that a signal handler
  raises was taken at some thirty places for a failure of the file system,
  recorded, or answered with `False`; now a `TimeoutError` without an error
  number, and an `OSError()` without arguments, propagate from every
  function as raised (an `OSError` with words cannot be told from the
  standard library's own errors for a path, and stays a failure). A `str` path that cannot be encoded is refused
  by every function of the tree in one wording, naming the path given. The
  README says that a `pathlib` path cannot carry a trailing separator.

Of the list of reboot operations, the companions and the reading of a
`._NAME`:

- **The list of reboot operations.** The two libraries mapped devices to
  drives differently and folded case by different tables; now both use one
  map (drives in the order of their letters, then volume names, and every
  name that stands for a device, so that a file reached through any of them
  is held; a device that no name, or a malformed volume name, stands for
  cannot be resolved, and the list is then unreadable) and NTFS's own table
  of upper cases (`$UpCase` of Windows 7 and later, as ntfs-3g reconstructs
  it), so that names are compared as NTFS compares them. A value is never
  asked for beyond 64 MiB. A listed path that cannot be examined, other
  than one that is not there, is taken for a folder, which holds what it
  contains; a removal refuses a listed folder, the target included; and
  `is-junk-file` reads the list once per run. Three handlers of the Python
  package's list that the fix of interrupts had not reached now let what a
  signal handler raises go further too.
- **The reading of a `._NAME`.** The list of attributes was read where its
  entry said, while `copyfile`, the kernel and Samba read it at the fixed
  offset 84, so that a crafted `._NAME` could show this reader one list and
  macOS another; now it is read only at offset 50, as the first of exactly
  two entries, and any other layout keeps the file. Bytes that no entry
  claimed could hide a resource fork; now every byte after the table must
  belong to exactly one entry, and the resource fork must be the last.
- **Companions.** Inside a junk folder the companion of a listed file was
  removed; now the companion of a listed file or folder is kept there too,
  and a removal looks again for a listed entry before the companion's
  unlink. Companions were ordered by their verdict, so that `._x.tmp` could
  go before `x.tmp`; now every `._*` name comes after the other files of
  its folder, whatever its verdict. An orphan companion, or one whose file
  is junk, is judged by its name, and its deletion is no longer bound to
  its content. The Python package rounded a birth time read as a float to
  the nearest microsecond, which could make a file older than it was; now
  it allows for the float's own error and rounds up.
- **Found by the pipeline on Windows.** A list entry written with an 8.3
  short name (`C:\PROGRA~1\…`, as an installer may write it), or a target
  given by one, did not match the other spelling, so that a listed file
  and its companion were removed (it failed open); now every listed entry
  and every target is compared by its final path, a file whose identity is
  known included (a file put in its place later has a new identity), and
  one whose final path cannot be had is held. From Python 3.12, `os.fstat`
  on Windows gives the change time in `st_ctime`, where `os.stat` gives
  the creation time, so that a companion examined by one call and read
  through the other could look changed, and was kept at random; now the
  newest time on Windows is made of the modification and creation times
  alone, as the crate's is.
- **The tests.** Every test of both libraries sees the machine's own list
  of reboot operations empty unless it is marked to read it, and the tests
  that run the real programs assert the outcome of whichever state their
  own run reports, so that no machine's list can change a result; the
  margins of the timing tests hold on a loaded virtual machine.

#### The rest of 0.4.0

Two additions, decided by the project owner on 2nd December 2026: an
**unsafe option** on every function and command, and a new function and
command, **`clean_dir` / `clean-dir`**. **Two breaking changes for Rust
callers**, made once, so that later additions break no caller again:
every function that takes options now takes one `&Options`
(`remove_empty_dir(path, true)` becomes `remove_empty_dir(path,
&Options::new().recursive(true))`; `is_junk_file(path)` becomes
`is_junk_file(path, &Options::new())`); and **`NameVerdict` gains the
variant `PendingReboot` and becomes `#[non_exhaustive]`**, so that a
`match` on it outside the crate needs a wildcard arm. `NonJunkReason`,
which was `#[non_exhaustive]` already, gains `PendingReboot` and
`UnsafeSuspended(rule)`; the new `CleanOutcome` has the fields `removed`
and `unsafe_suspended`. **No Python call breaks**: the new options are
keyword arguments with defaults; but what is deleted by default changes,
as the section above says.

- **The unsafe option** (`Options::allow_unsafe`, `unsafe=True`,
  `--unsafe`): a regular file whose name only overridable unsafe rules
  match is junk. Data schema 5 requires `overridable` on every unsafe file
  rule; the review of all 219 of them made 34 overridable (backups,
  editor and swap copies, the configuration copies of package managers,
  `*.!qB`), approved by the owner, and the owner's decision 13 made three
  more so, `*.!ut`, `*.!bt` and `*.bc!`, safe until then: 37 in all. It
  fails closed (a name that any rule that is not overridable also matches
  stays refused, so `.NAME.swp` does, by `*.swp`, and `.NAME.un~`, by
  `*.un~`), an exact name decides alone, a companion that it lets go by
  its own name must be released as a companion too, and no folder is ever
  affected. `Rule::overridable` (Python `Rule.overridable`) says which;
  `is-junk-file --unsafe --explain` says "but overridable, so --unsafe
  counts it as junk". On Windows, while the list of reboot operations
  cannot be read, the option is suspended (below).
- **`.tmp` judged by its age**: junk once older than 30 days, or 2 days
  with the unsafe option; the age is the time since the last modification
  (decision 15), a time unknown or at or before 1601 is young, and a
  removal or cleaning makes sure of it again as it deletes, keeping a file
  whose times have changed or are not known. On Windows a file named in
  the list of reboot operations (`PendingFileRenameOperations` and
  `PendingFileRenameOperations2`, read through `RegGetValueW` by both
  libraries, at any size up to 64 MiB, every marker stripped and every
  form of path resolved), or inside a folder named there, is never junk.
  Every judgement of a file on disk consults that list for every verdict:
  `classify` gives a listed file the new verdict
  `NameVerdict::PendingReboot` (Python `Verdict.PENDING_REBOOT`), which is
  never junk and has no rule, and `is-junk-file --explain` says "kept until
  the next restart" and why; a removal refuses it with
  `NonJunkReason::PendingReboot` (Python `NonJunkReason.PENDING_REBOOT`),
  whatever its name; a cleaning keeps it, its companion (never read) and
  the describer of its folder (conformance word `pending-reboot` for
  both). Where it cannot be told whether a file is listed, it is taken to
  be. Where the list cannot be read (an entry that cannot be resolved
  included), ages fall back to the newest of the modification, change and
  creation times, and the unsafe option is suspended: a removal refuses
  what it alone would let go with `NonJunkReason::UnsafeSuspended` (Python
  `NonJunkReason.UNSAFE_SUSPENDED`, conformance word `unsafe-suspended`), a
  cleaning sets `CleanOutcome::unsafe_suspended`, and `clean-dir` and
  `is-junk-file --explain` say so. On Windows a deletion judged by age or
  contents shares reading alone, so that a file open for writing is kept.
  Schema 5's `junk-after-hours` and `overridable-after-hours` (on `tmp`
  alone); `Rule::junk_after_hours` and `Rule::overridable_after_hours`.
- **The platform rule**: off macOS, `.DS_Store` is plain junk and a
  `._NAME` beside a file that stays goes if nothing has touched it for ten
  minutes and it holds no resource fork with content, read with certainty
  (Samba's `vfs_fruit` keeps resource forks in `._NAME` files on Linux
  servers): an AppleDouble file every byte of which its entries claim, its
  fork the last entry, save Samba's leftover of a wiped blank fork, and
  whose list of attributes, read only at offset 50 in the first of exactly
  two entries, names no `com.apple.ResourceFork`; on macOS both keep their
  protection;
  `.AppleDouble` and `@eaDir` keep it everywhere. Schema 5's `protected-on`
  and `fork-check`; `Rule::protected_on`, `Rule::fork_check`, `Platform`
  and `ForkCheck` (Python alike). Off macOS, `is_junk_file` and `classify`
  therefore answer otherwise for a `.DS_Store` beside other files than on
  macOS, and for a `._NAME` that holds no fork.
- **`clean_dir`, `check_clean` and `clean-dir`**: remove the junk files of a
  directory or tree, and never a directory; unsafe folders never entered,
  but inside a junk folder; every file of a junk folder met below the
  target removed and every folder kept, and a junk folder named as the
  target judged entry by entry; describers judged whole; the companion of a
  folder kept; the root of the system refused, under any path; on failure,
  carry on and fail at the end with every failure
  (`JetsamError::IncompleteClean`, Python `IncompleteCleanError`, exit
  status 3); `CleanOutcome`. Written with the removal's machinery, against
  every backend; `clean-dir` prints each file as it removes it.
- **Targets**: for a cleaning, `link/` and `link/.` name the directory that
  the link leads to, as POSIX resolves them (a removal refuses them as the
  link, as 0.3.x did); for both, a parent that may be searched but not read
  is opened for search alone (`O_SEARCH` on macOS, `O_PATH` on Linux).
- **The programs** escape every path that they print, reversibly (see
  [Paths as the programs print them](#paths-as-the-programs-print-them)).
- **Rust API**: `Options` (`#[non_exhaustive]`, built with methods);
  `clean_dir`, `check_clean`, `CleanOutcome` (`removed`,
  `unsafe_suspended`), `JetsamError::IncompleteClean`; the new fields of
  `Rule`; `Platform`, `ForkCheck`. `is_junk_name` and `is_junk_file` take
  `&Options`. **`NameVerdict` gains `PendingReboot` and becomes
  `#[non_exhaustive]`**: a `match` on it outside the crate needs a
  wildcard arm (the second break for Rust callers, made once, so that a
  verdict added later breaks none). `NonJunkReason::PendingReboot` and
  `NonJunkReason::UnsafeSuspended`.
- **Python API**: `clean_dir`, `check_clean`, `CleanOutcome` (`removed`,
  `files_removed`, `unsafe_suspended`), `IncompleteCleanError` (which
  pickles, as every exception does), `Verdict.PENDING_REBOOT`,
  `NonJunkReason.PENDING_REBOOT` and `NonJunkReason.UNSAFE_SUSPENDED`, the
  keyword argument `unsafe` on `is_junk_name`, `is_junk_file`,
  `remove_empty_dir` and `check_removable`, and `recursive` on the new
  functions; the new fields of `Rule`; `Platform` and `ForkCheck`.
- **Unchanged, by decision:** a removal still stops at the first failure
  that its check could not foresee (decision 5); describers keep the rule
  of 0.3.1, judged whole (decision 6).
- **The data's notes and evidence corrected** (decisions 10 and 11), in 43
  rules and the header of `data/extensions.toml`: notes that omitted a
  second use (`wbk`, `*.swp`, the Vim swap extensions), did not say why
  the rule is unsafe (`peak`, `kicad_prl`, `aria2`, `*.!qB`) or
  contradicted their evidence (`xdv`), and evidence for the 19 unsafe
  rules that had none. No verdict was changed by the corrections. One rule
  was added on the hostile review: the pattern `*.un~` (Vim's persistent
  undo history), unsafe and not overridable, so that the data holds 31
  patterns.
- The conformance file (schema 5) gains the keys `platform`, `unsafe`,
  `age-hours`, `minutes-later` (the case judged that many minutes later,
  for the quiet period of a `._NAME`), `contents` (bytes in hexadecimal)
  and `listed` (the entries that an injected list of reboot operations
  names, on every platform), and `[[clean]]` cases: 115 file names, 31
  folder names, 55 files, 68 removals and 50 cleanings. The Rust runner
  moves into the crate, so that every case runs under both platforms on
  every platform. The extension assembler (2.2.0) takes `overridable` and
  the keys of age from the notes, and `sync-data` (2.2.0) reports the
  overridable rules.

### 0.3.1 (2nd December 2026)

An unsafe folder in another spelling was removed with its parent. 0.3.0
refused a folder named as the target if its name was that of an unsafe
folder rule in any ASCII case (`.trash` for `.Trash`), but compared a
folder met inside a tree with the rules exactly, so `remove-empty-dir -r
base`, with `base/.trash` holding only a `.DS_Store`, removed both (status
0, "removed 2 directories, 1 file"); on a Mac's own volume, which ignores
case, `base/.trash` is the very folder `base/.Trash`. Nothing that was not
junk was ever removed, but the protection of unsafe folders themselves
failed. Decided by the project owner on 2nd December 2026:

- **One judgement of folder names**, in both libraries, wherever a folder
  is judged: the target, every folder above it, every folder met inside a
  tree, and `classify_directory_name`. An exact folder rule decides alone;
  otherwise an unsafe folder name equal to the folder's without regard to
  ASCII case (the first in the data of two that are equal so:
  `$recycle.bin` is `$Recycle.Bin`); otherwise an unsafe folder pattern
  that matches it so; otherwise it is unlisted. So `.trash`, `.TRASHES` and
  `$recycle.bin` stop a removal wherever they are met, with or without
  `--recursive`, and `classify_directory_name(".trashes")` answers `Unsafe`
  with the rule `.Trashes` (0.3.0 answered `Unlisted`). Junk and describer
  folders still match their exact names alone; the target is still also
  compared by its identity.
- **Data schema 4: patterns for folder names**, `[[directory-pattern]]`,
  of the syntax of the patterns for file names, matched without regard to
  ASCII case, and never safe: both libraries refuse a safe one (removing
  folders whole by pattern is a separate decision for the owner). The first
  is `.Trash-*`, the Trash of every user of a Linux desktop on a removable
  volume (`.Trash-1001` and `.trash-1234` are refused; the exact rules
  `.Trash-0` and `.Trash-1000` keep their own notes). The data of schema 3
  is refused. New API: `RuleKind::DirectoryPattern` (Python
  `RuleKind.DIRECTORY_PATTERN`; conformance word `directory-pattern`) and
  `data::directory_patterns()` (Python `directory_patterns()`).
- **The data is checked across its folder rules**: both libraries refuse
  a safe folder name that an unsafe folder name equals, or an unsafe folder
  pattern matches, without regard to ASCII case.
- **Unchanged, by decision:** a junk or describer folder is still removed
  whole, whatever its entries are called, unsafe folders inside it
  included; `.trash` has no rule of its own, and is refused as `.Trash`.
- `remove-empty-dir --help` says that unsafe folders are refused in any
  ASCII case; `sync-data` 2.1.0 reports the folder patterns too, each count
  with the noun it needs; the conformance file (schema 4) gains 11 folder
  names and 10 trees, and both libraries gain tests of every place where a
  folder is judged, a Mac's own volume included.

### 0.3.0 (1st December 2026)

The changes of the hostile review of 30th November 2026:

- Data schema 3: the required `describer` key; `.DS_Store`, `.AppleDouble`
  and `@eaDir` are describers. New API: `NameVerdict::Describer`,
  `Rule::describer`, `NonJunkReason::Accompanies`,
  `NonJunkReason::InsideUnsafe` and `NonJunkReason::NamedStreams` (in
  Python `NonJunkReason.NAMED_STREAMS`; conformance word `named-streams`).
- An unsafe pattern or extension now outranks a safe pattern.
- `tmp`, `download`, `glh` and `lai` are no longer safe; `imgcache.*` gave
  way to exact names; 176 names were added, and guards for Vim, Kate,
  iCloud, ownCloud and AFS files.
- Removal: companions looked at again before they go; describers last,
  after a fresh listing; unsafe targets refused in any spelling and from
  inside; late mounts, bind mounts and replaced directories refused; macOS
  access control lists and Windows read-only folders predicted.
- Windows: both libraries work through directory handles, so a junction
  swapped in cannot redirect a removal: the Rust crate through one audited
  module of system calls, the Python package through ctypes. Folders are
  listed through their handles; each entry is examined and deleted through
  one handle that shares no deletion, with POSIX semantics where the file
  system has them; over network shares every entry opened must be the one
  its listing identified. Folders carrying named streams, and entries held
  open without shared deletion, are refused beforehand.
- Removal, after the review of the Windows engines: folders kept in their
  place, pinned on Windows and elsewhere looked at again before each
  deletion, relisting and removal; on Windows a file another program holds
  is waited for briefly; the recycle-bin refusal decided on the path read
  back from the opened parent, or else on its canonical path once it is
  shown to be the parent's; on Windows the path given read as Win32 reads
  it.
- Removal, after the final review: on Windows every deletion is made on a
  thread of its own and cancelled when another program's opportunistic
  lock holds it (after a tenth of a second on a local volume, five seconds
  on a network share, whose server may be slow), so no lock stalls a
  removal; the check predicts entries being deleted by others,
  write-protected media, read-only shares and, on network shares and FAT,
  files that other programs hold, and changes nothing at all (it opens,
  reads and closes: a dry run can no longer delete anything, as the mark
  for deletion that the check made for a while could, through a lost
  network session, an abandoned mark or Ctrl+C); a file that a running
  program has loaded stops the removal with a refusal that says so; only
  deletions that took effect are counted; the parent of the target looked at with the
  rest of the chain where folders are not pinned; each describer after a
  fresh look; companions judged by stored names; the NT form of a path
  taken exactly by both libraries; Linux mount IDs read from
  `/proc/self/fdinfo` where `statx` does not give them.
- `tests/unsafe_policy.rs` enforces that unsafe code lives in one module,
  reading every Rust source of the package and the generated tables, and
  refusing a module or an inclusion that it could not read.
- Command-line programs: no panic on a closed pipe; digit grouping after
  CLDR 48; ASCII separators outside UTF-8 locales; a complete `--help`.
- Python: every finding of the review for the package (exceptions that
  pickle, Windows long paths, read-only file systems, data errors, names
  given as bytes) and parity with the crate throughout. On Windows the walk
  waits for the thread that makes its deletions through no lock written in
  Python (one Ctrl+C inside `threading.Event` could deadlock both, in every
  version from 3.11 to 3.14), and never closes a handle that a deletion may
  still be using, however many interrupts arrive.
- Tooling: `make check` adds coverage (complete in both languages), the
  toolchain check and the minimum supported Rust; `sync-data` 2.0.0 never
  rewrites `Cargo.lock` and keeps what it replaces; the extension assembler
  2.0.0 refuses to lose changes made by hand.
- The test pipeline, its badge, and Dependabot.

### 0.2.0 (30th November 2026)

- The names that systems write into folders by themselves:
  `.directory` (file), `.AppleDouble` and `@eaDir` (folders, removed whole),
  `._<name>` (companion pattern).
- Directory rules: junk folders are removed whole; unsafe folders stop a
  removal, even as its target.
- Companion patterns, resolved against the file they accompany.
- Data schema version 2.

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
| `safe` defaults to true; samples mark `bak` and `log` safe | `safe` is required; conservative policy (and, since the hostile review, `tmp` unsafe) | A default of "safe" fails open; `.log`, `.bak` and `.tmp` can hold data that exists nowhere else. |
| Exact-name sets only | Exact file names, folder names, and `*` patterns with companions and describers | The brief's own list holds patterns (`~$*`, `.nfs*`, `.#*`) and folders (`.Trashes`). |
| Sample code follows symbolic links | Links are never followed | The brief's edge-case table requires it. |
| Validate, then delete the tree | Validate, then remove re-checking every entry, through directory handles on Unix and Windows | Deleting the tree after validating would delete files that appeared in between. |
| "All or nothing" | Nothing but junk is ever removed; all or nothing for a tree that does not change; `Incomplete` otherwise | Strict all-or-nothing is impossible on a live file system; the error says what happened. |
| `scripts/sync-data.sh` (bash) validating only | `scripts/sync-data` (POSIX sh) that validates, then copies | POSIX sh runs on every system the project supports, where bash may be missing; a script named "sync" should sync. |
| Three exit statuses for `remove-empty-dir` | Four (3: stopped part-way) | Callers must be able to tell a partial removal from a refusal. |
| — | `--explain`, `--dry-run`, `check_removable`, `classify`, locale-aware counts | To explain refusals, preview removals and follow the project's formatting rules. |

## Known limitations

- **Races.** The invariant (nothing but junk is removed) holds under
  concurrent changes, up to the instant between the last look at an entry
  and its removal, which no program can close; all-or-nothing does not
  hold under concurrent changes (see above). On Unix that instant is
  exactly the interval between the `fstatat` that takes a file's status
  again, relative to its folder, and the `unlinkat` that follows it on the
  same folder's descriptor: POSIX has no call that unlinks a name only if
  it still names a given file, so a process that can write to the folder
  and renames another file over the name in that interval has that file
  unlinked in its place; and a folder moved out of the tree after the
  walk's look at the chain of folders can still have the one entry being
  unlinked, which was judged junk, deleted where it went. On Windows the
  folders being worked in, and the entry being deleted, are pinned. A
  cleaning has the same instant, file by file.
- **The folders of the system are those listed** in
  [How a removal works](#how-a-removal-works-and-what-it-guarantees), and
  no others: software installed elsewhere (`/home/linuxbrew`,
  `~/Applications`, `%LOCALAPPDATA%\Programs`, a `Program Files` on another
  drive than the system's) is cleaned and removed as any folder of one's
  own, and on platforms other than Windows, macOS and Linux no folder is
  refused but the root of the system. A folder met inside a walk is
  recognised by its identity alone, which the path-based backend reads on
  Unix only. What no comparison of paths, or of the identities of the target
  and the folders above it, can see is not seen: a **directory hard link of
  HFS+**, which shows a folder below another parent (`ln` cannot make one;
  only Time Machine made them, on HFS+ backup disks that macOS no longer
  formats), lets a folder inside one of the folders of the system be
  reached through a path that names none of them, and only the identity of
  the folder itself is then compared; and a bind mount is seen only through
  the mount table of Linux, so a mount made in another mount namespace (a
  container's) is not.
- **Installations of Windows are told by their contents.** One whose
  folder of Windows is renamed, or holds no `System32`, is not one, and is
  cleaned as any folder; a copy of an installation kept as a backup (a
  folder holding `Windows\System32`) is one, and is refused as the running
  system would be, its users' folders apart. Where a folder above the
  target can be searched but not read, only the usual spellings of the two
  names are looked for, so a `wInDoWs` on a case-sensitive volume there is
  not seen.
- **Mounted shares that are not seen.** A share is told by its mount where
  the system says what it is: the kernel's SMB client on Linux, `smbfs` on
  macOS, and gvfs and kio-fuse among the FUSE clients. Other FUSE clients
  (smbnetfs, fusesmb, macFUSE's), a share mounted in another mount
  namespace (a container's), and a share of this computer reached through
  one of its own network addresses other than the loopback's
  (`//192.168.1.5/photos`) or through a name that no label of its host name
  begins, are shares like any other; an administrative share is recognised
  by its name whatever the server. On Linux without the table, a share that
  gvfs or kio-fuse shows is told by the names of its folders alone, which
  another FUSE file system could imitate.
- **Files judged by what they hold, or by their age.** A `.tmp` judged
  old, or a `._NAME` read off macOS and found without a resource fork, is
  deleted only if it has not changed since: on Unix its identity and times
  are taken again with `fstatat` immediately before the `unlinkat`, and on
  Windows the deleting handle, which shares reading alone, reports them
  itself. What remains is the instant after that last look: on Unix, a
  file written to in that interval goes as it was judged (the unlink names
  the file; it cannot name its contents); on Windows, no other program can
  open the file for writing once the deleting handle holds it, and one
  that already had it open for writing keeps it from being deleted. The
  quiet period of a `._NAME` (ten minutes) assumes that a program writing a
  fork does not pause for longer between the header and the data. Ages
  follow the clock: a clock set far ahead makes files old, and a time in
  the future makes a file young. A file's age is that of its modification
  time, which a program can set back at will (`touch -t`, an archive
  extracted with its times); a file so dated is judged by the date it
  bears. The list of reboot operations exists on Windows alone, is read
  once per call, and is followed as it stood when it was read; a file added
  to it during a removal or cleaning is not seen.
- **Another system's Windows disk.** Only the running system's list of
  reboot operations is known. Cleaning or removing on a Windows disk from
  elsewhere — from Linux, from macOS, from WSL, or from another
  installation of Windows — can therefore delete an installer's files that
  are queued for that system's next restart: a `.tmp` staged with the old
  modification time of the library it carries is junk at once by its age,
  where the system that queued it would have kept it. This is documented,
  not mitigated, by the owner's decision on the hostile review of 0.4.0:
  clean such a disk from its own system, or after that system has
  restarted.
- **Predictions are best effort.** The Linux immutable attribute
  (`chattr +i`) is invisible to `stat`, so a removal meeting it stops with
  `Incomplete` rather than being refused up front; so does any other
  refusal that cannot be seen beforehand.
- **Only ASCII case is folded.** A folder's name is compared with the
  unsafe folder names, and with the folder patterns, without regard to
  ASCII case — the letters `A` to `Z` alone — wherever a folder is judged:
  the target, every folder above it, and every folder met inside a tree.
  No other case is folded, and no Unicode normalisation is made. A volume
  that folds case more widely (APFS and HFS+ on a Mac, NTFS, ext4 or f2fs
  with casefolding, a CIFS mount of a server that folds case) opens an
  unsafe folder under spellings that only Unicode folds to its name
  (`.Traſhes` or `.Traſh-1000`, with a long s), and a folder stored under
  such a spelling is not seen as unsafe by its name: met inside a tree, it
  is judged as an ordinary folder (entered and judged entry by entry by a
  recursive removal, so it still stops at anything in it that is not
  junk), and above the target it does not make the target lie inside an
  unsafe folder. On Linux the path read back from the opened parent keeps
  the spelling used to open each folder, so a folder above the target
  opened under such a spelling is missed the same way (found plausible by
  the final review, and not tried, having no such file system at hand).
  The target itself is also compared by identity with the folder that each
  unsafe folder name names exactly, and is refused under any spelling; the
  folders inside a tree are not, as comparing every folder walked with
  every unsafe name by identity would cost a look-up of each of the 47
  unsafe names in every folder walked. A folder pattern names no folder,
  so a folder that only a pattern makes unsafe (`.Trash-1001`) is matched
  by its name alone, even as the target.
- **Mount IDs on Linux.** Both libraries read the mount ID of every folder
  (from `statx` on Linux 5.8 and later, and from `/proc/self/fdinfo` where
  `statx` does not give it); where neither is available (a kernel before
  3.15, or `/proc` absent), a bind mount of the same file system cannot be
  told apart, and only the device is compared.
- **Network shares.** The server resolves every name by path, so each name
  a listing gave must open the object of the file ID that listing reported;
  a share whose listings give no file IDs, or only zeros (the Parallels
  share `\\Mac\Home`, for example), is refused. The file IDs compared are
  the 64-bit ones that a listing gives: on a share served from ReFS, whose
  64-bit file IDs need not be unique, two objects could share one, and the
  check could take one for the other (no ReFS share was at hand to try).
  Mount points cannot be detected on a share whose objects all report the
  volume serial number 0, as the Parallels share's do. Removal over SMB was
  tested through Windows' own server (`\\localhost\C$`) and the Parallels
  share only: NAS shares (Synology and others, where `@eaDir` and
  `.AppleDouble` live) are untested. Most run Samba, which normally reports
  file IDs; a share that reports none is refused, safely, with a message
  that says so. Samba holds a folder that the removal has open against its
  other SMB clients only, not against the programs of the NAS itself (its
  indexer, which writes `@eaDir`) or its NFS clients, and on a network
  share the removal relies on that hold rather than looking at each folder
  again: a program on the NAS that moved a folder during a removal could
  not be seen (found plausible by the final review, and not tried, having no
  Samba server). On a network share, as on FAT and exFAT, a file is deleted
  only once every program has closed it, so the check refuses a junk file
  that another program has open there.
- **Streams and extended attributes.** On Windows a folder carrying named
  data streams is refused. On macOS and Linux the extended attributes of a
  folder are not examined, and go with a folder that is removed (Finder
  sets them on ordinary folders, so refusing them would refuse almost
  every folder a Mac has opened). A junk file's streams and attributes go
  with it.
- **Programs that hold files open.** On Windows a removal never waits
  long on another program's opportunistic lock, which a reader of a file or
  a lister of a folder may take, and which a deletion must break, on a
  local volume: an open that meets one completes at once, and is tried
  again for about a tenth of a second while the holder does not share
  deletion (0.15 to 0.17 seconds as measured on a Windows 11 guest, whose
  pauses of 20 milliseconds run long); the deletion itself, which must wait
  for the holder to let go, is made on a thread of its own and cancelled
  after about a tenth of a second (every outcome came within five seconds
  in the tests, Ctrl+C included). A holder that does not let go stops the
  removal at that file, part-way, having removed only junk (the check
  cannot see it: see below); one that lets go when asked is waited for. The
  system is asked whether a cancelled deletion took effect, and only then
  is it counted; one that a second of cancelling did not end (none has
  been seen on a local volume) is reported as unanswered, since it may yet
  take effect, and the removal stops there. Reading a `._NAME` off macOS
  is bounded alike: its open completes at once on another program's
  opportunistic lock, and is tried again five times, 20 milliseconds
  apart; the reading is made on a thread of its own and cancelled after the
  limits of a deletion (a tenth of a second on a local volume, five seconds
  on a network share). A reading that cannot be made within them has
  failed: the `._NAME` is kept, and a cleaning reports it. A wait given up
  so may leave its thread waiting on the other program for as long as the
  system pleases, so a walk gives up three at most: after the third, every
  further reading or deletion of that walk is refused at once, as one that
  another program held ("another program holds it open and did not let go
  of it when asked (an opportunistic lock)"), and no further thread is
  started.
- **Slow servers, and programs on a server.** On a network share every
  call is a round trip to the server, which load can slow far beyond a
  tenth of a second, so a deletion there is waited for five seconds before
  it is first cancelled, then cancelled every tenth of a second, and given
  up only after ten seconds of that (a slow server was otherwise taken for
  another program's lock: found by the focused review of 1st December
  2026). But a program that holds a junk file of a share, on the server
  itself (and, untried, another client through its lease), can hold the
  removal for as long as it holds the file: Windows' redirector does not
  return from the cancellation of a deletion until the server has answered
  it, and Windows' server answered only once that program let go (measured
  through `\\localhost\C$`: 2.9 to 20 seconds). No client can cut that
  short; the removal then goes on.
- **Folders held during a removal.** On Windows other programs cannot
  rename, move or delete the folders being worked in, nor the parent of the
  target, until the removal is done with them: they meet a sharing
  violation. That is intended. A folder that another program holds open
  with the right to delete it (whether or not that program shares that
  right), or without sharing the right to read it, refuses the removal.
- **What the check cannot see.** The check, and so a dry run, changes
  nothing at all, so on Windows it cannot learn what only an attempt to
  delete reveals: a junk file that a running program has loaded as an
  image (a DLL that an installer extracted into a folder of temporary
  files, and runs), and another program's opportunistic lock that the
  deletion would have to break and that the program does not let go of. A
  tree holding one passes the check (and the dry run reports it as
  removable); the removal then meets it, says so (`a running program has
  it loaded`, or `another program holds it open and did not let go of it
  when asked`), and stops part-way, with exit status 3 and only junk
  removed. For a while the check marked each entry for deletion and
  cleared the mark at once, to learn of both; the focused review of 1st
  December 2026 showed that a network session lost between the two, a mark
  abandoned to its thread when the program then ended, or Ctrl+C (which
  ends a Rust program at once) left the mark in effect, and the entry was
  deleted, in a dry run. The owner chose a check that never writes.
- **The cost of keeping folders in place on Unix.** Every deletion looks
  again at each folder from the parent of the target down: measured on a
  Mac's own disk, about 37% more time (3.4 seconds instead of 2.5 in Rust,
  8.0 instead of 5.9 in Python, for 50,000 files ten levels deep), and on a
  network file system one round trip per folder level per file.
- **Interrupts.** An interrupted dry run has changed nothing, in either
  library, whenever the interrupt comes. In the Python package every
  directory that a removal or a cleaning opens is closed exactly once,
  whatever single interrupt arrives (a `KeyboardInterrupt`, or whatever a
  signal handler raises), wherever it arrives: the opening hands the
  directory to the walk with no instant of an interrupt in between (on POSIX
  `os.open` is called from C, which stores the descriptor before control
  comes back to Python), a closing gives the directory up in the instruction
  before `os.close` or `CloseHandle` itself is called, and the clean-up at
  the end of a walk keeps an interrupt that arrives while it closes, closes
  the rest, and then raises it. Under real signals (at least 8,000 runs on
  each of Python 3.11, 3.12, 3.13 and 3.14, 19,078 of them interrupted) no
  descriptor was lost, where before about one interrupted walk in ten lost
  one. A Ctrl+C leaves no handle open in the Python package on Windows
  either: a deletion under way is cancelled until it answers, or, once it
  has gone unanswered through pauses that add up to a second on a local disk
  (ten on a network share), is left to the thread that makes it, which
  closes its handle once it answers; only then does the interrupt go
  further. What remains: Python offers no way to keep an interrupt out of
  every instruction, so a second interrupt that arrives at the very instant
  at which the clean-up turns back to its closing, after keeping a first,
  ends it, and the directories that it had not yet closed stay open; on
  Windows, an interrupt delivered at the very instant at which the settling
  of a deletion begins, right after a first, or at which the settling takes
  itself up again after keeping a further one (the entry of the function
  that settles it, the one instant that no guard covers), ends that settling
  early: the deletion is then left to the thread that makes it, which closes
  its handle once it answers (so no handle is ever closed under it, nor left
  open), and it may still take effect (a Ctrl+C pressed again a human
  interval later is kept); and since the settling keeps each further
  interrupt by calling itself again, a storm of interrupts can reach
  Python's recursion limit (1,000 frames by default, less the depth of the
  caller's stack): after nearly a thousand interrupts within the settling of
  one deletion, what goes further is a `RecursionError`, with those
  interrupts chained to it, rather than the first interrupt, though the
  deletion is settled all the same; and a storm that went on long enough
  would end the settling early, as above; and a frame-evaluation hook (PEP
  523, which some debuggers install) makes the return of every Python
  function an instant of an interrupt too, at which a directory being handed
  back can be lost. A Rust program knows no such interrupt: Ctrl+C ends the
  process, and a deletion under way with it, which takes effect or not as
  the system has it.
- **Names, and one exception.** File contents are not examined, by
  design; an unusual file that happens to carry a safe name (`notes.temp`)
  is treated as junk, and everything inside a junk folder is treated as
  junk. The one exception is a `._NAME` off macOS beside a file that stays,
  whose first 64 KiB at most are read for a resource fork (see
  [The platform rule](#the-platform-rule)); on macOS, and for an orphaned
  `._NAME`, nothing is read, and unsafe guards still protect the known
  conventions that produce `._` names (`._sync_*.db*`).
- **Mac clutter off macOS.** Cleaned or removed off macOS, a drive or share
  that a Mac also uses loses its `.DS_Store` files (view settings, and the
  Finder's copy of Finder comments) and the `._NAME` files that hold no
  resource fork (tags, Finder information and the other extended
  attributes of their files): the owner's decision 7, taken with this cost
  known. Among those attributes is the quarantine attribute
  (`com.apple.quarantine`) of what was downloaded: back on a Mac, such a
  file is no longer marked as downloaded, and Gatekeeper does not check it
  when it is first opened, as it would have. A `._NAME` that cannot be read
  with certainty, or that something touched in the last ten minutes, is
  kept.
- **`__MACOSX`** — see [What systems write into folders by themselves](#what-systems-write-into-folders-by-themselves).
- **Depth.** Each level of a tree being removed or cleaned holds one open
  directory handle: a removal of a tree deeper than the process's limit on
  open files fails in the check, before anything is removed, and a
  cleaning reports each folder that it cannot open for that reason, and
  goes on. On Unix every deletion looks at each folder from the parent of
  the target down (above), so the cost of a deep tree grows with the square
  of its depth, in a cleaning as in a removal.
- **Paths longer than macOS can report.** macOS cannot read back the path
  of a folder that lies deeper than 1,024 bytes (`MAXPATHLEN`, its
  terminating NUL included), and answers `ENOSPC` ("No space left on
  device"), as if a disk were full. A target below such a folder is refused
  before anything is removed, by both libraries alike, never as a full
  disk, since where it lies cannot be told. Given by its full path, longer
  than macOS takes, its parent cannot be opened: `ENAMETOOLONG`, as the
  system words it ("File name too long"). Given from a current folder that
  lies that deep, its parent cannot be located, and given as `.` or
  `x/..`, it cannot be made canonical: both libraries say why in words of
  their own, "its path is longer than macOS can report (MAXPATHLEN: 1,024
  bytes, the terminating NUL included)", with `errno` `ENAMETOOLONG` in
  Python (the Rust crate's error is of the kind `InvalidFilename`, which is
  `ENAMETOOLONG`'s). Before the second review of 0.4.0 the target given
  from such a current folder was refused as a parent that cannot be
  located, in both libraries, the cause alone saying why.
- **Number formatting** follows a snapshot of CLDR 48 (30th November 2026).

## Supporting jetsam

jetsam and junk-cleaner are free software in both senses of the word: free
as in freedom, under the GNU General Public License, which lets you run,
study, share and change them as you wish; and free as in free beer, at no
cost to anyone. Nothing is asked of you to use them, and nothing ever will
be.

If you find them useful, and would like to support their further
development, a donation in Bitcoin is warmly welcomed, though never
expected:

`bc1q2uwxq38qy8430rk80w5qppg2zf8fug8684je54`

## Licence

Copyright © 2026 Xanagobe Development Operations. Written by Chris Morrison.

This program is free software: you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your option)
any later version. It is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
FITNESS FOR A PARTICULAR PURPOSE. See [`LICENSE`](LICENSE) for the full text.
