# junk-cleaner

**Detect junk and temporary files by name, and remove directory trees that
contain nothing else — without ever deleting anything that is not junk.**

`junk-cleaner` is the Python half of the jetsam project (Python 3.11 or
later, no dependencies). It shares one canonical, reviewed data source of
junk extensions, file names, folder names and name patterns for files and
for folders with the Rust crate `jetsam`, and both pass the same
conformance tests, so they give the same answers, down to which offending
entry a refused removal names first and the order in which a cleaning
removes its files.

Version 0.4.0 adds the `unsafe` option, `.tmp` files judged by their age,
the platform rule for the metadata of macOS, and `clean_dir`. Every new
option is a keyword argument, so no Python call breaks; **but what is
deleted by default changes**: see [Changes in 0.4.0](#changes-in-040).

## Installation

```console
$ pip install junk-cleaner
```

## Use

```python
from junk_cleaner import (
    ContainsNonJunkError,
    IncompleteCleanError,
    check_clean,
    check_removable,
    classify,
    classify_directory_name,
    classify_name,
    clean_dir,
    is_junk_file,
    remove_empty_dir,
)

is_junk_file("report.temp")  # True if it is a regular file named like junk
is_junk_file("~WRD0001.tmp")  # False: a young .tmp file can be the only copy of a document
is_junk_file("report.bak")  # False: a backup may be the only copy of the previous version
is_junk_file("report.bak", unsafe=True)  # True: a backup's rule is overridable
classify_name("Cargo.lock").verdict  # Verdict.UNSAFE: listed, but never junk
classify_name("Cargo.lock").rule.note  # why: Cargo.lock, yarn.lock... are source files
classify_directory_name("@eaDir").verdict  # Verdict.DESCRIBER: junk once it describes nothing
classify_directory_name(".trash").rule.key  # ".Trash": an unsafe folder, in any ASCII case
classify("USB/._holiday.jpg").verdict  # Verdict.COMPANION while holiday.jpg is there
classify("Photos/.DS_Store").verdict  # Verdict.DESCRIBER while a photo is beside it

print(check_removable("Holiday", recursive=True))  # e.g. "2 directories, 3 files"; nothing removed

try:
    removed = remove_empty_dir("Holiday", recursive=True)
except ContainsNonJunkError as error:
    print(f"kept {error.path}: {error.reason}")  # nothing was removed
else:
    print(f"removed {removed}")

print(check_clean("project", recursive=True))  # e.g. "3 files"; nothing removed
try:
    cleaned = clean_dir("project", recursive=True)  # every folder stays
except IncompleteCleanError as error:  # it carried on past each failure
    print(f"removed {error.cleaned}; failed: {error.failures}")
else:
    print(f"removed {cleaned}")  # cleaned.removed lists the paths
```

| Function | Answers |
|----------|---------|
| `is_junk_file(path, *, unsafe=False)` | Is it an existing regular file with a junk name? Any failure answers `False`. |
| `classify(path)` | The same, with the verdict and the rule (which says whether it is overridable), raising for paths that do not exist or are not regular files. On Windows a file on the system's list of files to rename or delete at the next restart is `Verdict.PENDING_REBOOT`, whatever its name or age, with no rule. A `str` path that the file system cannot encode (a lone surrogate on POSIX) names no file: `classify` raises `JunkCleanerIOError` with `errno` `EINVAL`, and `is_junk_file` answers `False`; the judgements of a name alone judge such a name as Windows would store it (WTF-8), and never raise. |
| `classify_name(name)`, `is_junk_name(name, *, unsafe=False)` | Decide a file name alone, without touching the file system (so a `.tmp`, whose age a name does not give, is unsafe; and the list of reboot operations, which a name cannot know, is not consulted). |
| `classify_directory_name(name)` | Decide a folder name alone, exactly as a removal and a cleaning judge every folder. |
| `remove_empty_dir(path, recursive=False, *, unsafe=False)` | Remove a directory, or a tree, that holds nothing but junk. |
| `check_removable(path, recursive=False, *, unsafe=False)` | What `remove_empty_dir` would remove; changes nothing at all (it opens, reads and closes). |
| `clean_dir(path, *, recursive=False, unsafe=False)` | Remove the junk files of a directory, or a tree, and nothing else: no directory is ever removed. Returns a `CleanOutcome` (`removed`, the paths in the order met; `files_removed`). |
| `check_clean(path, *, recursive=False, unsafe=False)` | What `clean_dir` would remove, and the failures it can foresee; changes nothing at all. |
| `extensions()`, `filenames()`, `directories()`, `patterns()`, `directory_patterns()`, `find_extension()`, `find_filename()`, `find_directory()` | The rules themselves (`find_directory` is the exact look-up alone). |

## How a name is decided

- A **regular file** is junk when its name matches a rule marked *safe*. An
  exact file name (`Thumbs.db`, `.directory`) decides alone. Otherwise any
  matching pattern or extension that is not safe wins, so such a name is
  not junk, but where its unsafe rules themselves let the file go (a `.tmp`
  by its age, below; with `unsafe=True`, the overridable rules); then the
  first matching safe pattern (`.thumbdata*`); then the extension after the
  last dot, compared without regard to ASCII case (`temp`, `crdownload`).
- A **companion** such as `._holiday.jpg`, which macOS writes beside
  `holiday.jpg` on volumes without extended attributes, is junk only once
  the file it accompanies is gone, or is junk itself (off macOS, also once
  it is read: see the platform rule below). The companion of a file or a
  folder on Windows' list of files to rename or delete at the next restart
  is kept, inside a junk folder too, and never read. A removal and a
  cleaning take every name that `._*` matches after the other files of its
  folder, whatever its own rules say of it (`._x.tmp` after `x.tmp`). A
  name that `._*` matches is a companion first: one that
  its own unsafe rules let go (an old `._report.tmp`; with `unsafe=True` a
  `._Makefile~`) goes only if it is released as a companion as well, and
  its verdict then names that rule of its own.
- A **describer** holds metadata about the other entries of its folder: the
  `.DS_Store` of the Finder (comments, for example), the `.AppleDouble`
  folder of Netatalk and the `@eaDir` folder of a Synology NAS. It is junk
  only once nothing it describes is left beside it.
- A **folder** is compared with the folder names and the folder patterns,
  by one judgement wherever it is met: as the folder to remove, above it,
  or inside the tree. An exact folder name decides alone: `@eaDir` and
  `.AppleDouble` are removed whole, whatever they hold, once nothing beside
  them needs them. Otherwise an unsafe folder name in any ASCII case
  decides (`.trash` is the unsafe `.Trash`, and of `$Recycle.Bin` and
  `$RECYCLE.BIN` the first in the data decides for `$recycle.bin`), then
  an unsafe folder pattern in any ASCII case (`.Trash-*`, the Trash of every
  user of a Linux desktop on a removable volume, and `*.inprogress`, the
  backup that Time Machine is making on an APFS backup disk). `.Trashes`,
  `.Spotlight-V100`, `.fseventsd` and `.vol`, among others, are listed as
  unsafe and stop any removal that meets them under any ASCII spelling of
  their names, with or without `recursive` (but inside a junk folder, which
  goes whole with everything in it, whatever its name), and a folder inside
  one of them is never removed. A junk or describer folder named as the
  folder to remove or to clean is judged entry by entry, like any other.
  Safe folder names match their exact spelling alone, and only the ASCII
  letters fold.
- **Forms never cross**: a symbolic link, a pipe or a device is never junk,
  a folder named `.DS_Store` is not the junk file, and a file named `@eaDir`
  is not the junk folder.
- **The unsafe option** (`unsafe=True`): a regular file whose name only
  *overridable* unsafe rules match is junk too. 37 rules are overridable,
  each reviewed: backups (`*.bak`, `*.old`, `NAME.EXT~`, the pattern
  `*.*~`), editor and swap copies (Vim's `.swo` and `.swn` files, `#NAME#`,
  `.NAME.kate-swp`), the configuration copies of package managers
  (`*.dpkg-old`, `*.rpmnew`, `*.pacnew`…) and the partial downloads of
  torrent clients (`*.!qB`, `*.!ut`, `*.!bt`, `*.bc!`); and a `.tmp` goes
  after 2 days rather than 30. It fails closed: a name that any rule that
  is not overridable also matches stays refused (`.#report.bak`, an Emacs
  lock; `.notes.swp`, which `*.swp` matches, SOLIDWORKS saving macros so;
  `.notes.txt.un~`, Vim's undo history, which `*.un~` keeps). A backup
  without an extension (`Makefile~`) matches no rule and stays. An exact
  file name decides alone, and **no folder is ever affected**. On Windows,
  while the list of reboot operations cannot be read (below), the option
  is suspended.
- **`.tmp` by its age**: a `.tmp` file not modified for more than 30 days
  is junk, one not modified for more than 2 days is junk with
  `unsafe=True`, and a younger one is not (it may be the working file of a
  running program, or after a crash the only copy of a document). The age
  is the time since the file's last modification (a copy keeps it); the
  time it was last read does not count, and a time unknown, in the future
  or (on Windows) at or before 1601 makes a file young. On Windows a file
  on the system's list of files to rename or delete at the next restart
  (`PendingFileRenameOperations` and `PendingFileRenameOperations2`, where
  installers stage the libraries they replace), or inside a folder named
  there, is never junk. Both values are read through ctypes
  (`RegGetValueW`, as the Rust crate reads them), at any size up to
  64 MiB, every marker that Windows puts before an entry (`*1`, `!`, `@`)
  stripped and every form of path (`\??\`, `\DosDevices\`, `\GLOBAL??\`,
  `\Device\…`, Win32 paths) resolved. Every judgement of a file on disk
  consults the list for every verdict, so `classify` answers
  `Verdict.PENDING_REBOOT`, a removal refuses the file with
  `NonJunkReason.PENDING_REBOOT` whatever its name, and a cleaning keeps
  it, its companion and the describer of its folder; where it cannot be
  told whether a file is listed, it is taken to be. Paths are compared
  final on both sides, whatever form either is written in (8.3 short names
  included, which installers write): each listed path is made final, and
  one not there yet through its nearest folder that is. Where the list cannot
  be read (an entry that cannot be resolved included), ages are reckoned
  from the newest of the modification, change and creation times instead,
  and the unsafe option is suspended: a removal refuses what it alone
  would let go with `NonJunkReason.UNSAFE_SUSPENDED`, and a cleaning keeps
  it and says so in `CleanOutcome.unsafe_suspended`; a `._NAME` is judged
  then as at any other time (the list names nothing that can be
  recognised, so the companion of a file it might name is not known to be
  one). On macOS and the BSDs, where every version of Python reads a
  file's creation time as a float of seconds, that time is rounded up past
  the float's own error to the next whole microsecond, so that the package
  can judge a file only younger than the Rust crate, which reads it
  exactly, never older (by some two microseconds at most). On Windows,
  where `os.fstat` gives the change time in `st_ctime` from Python 3.12
  and `os.stat` the creation time, a status read by either gives the
  modification and creation times alone, as the Rust crate's standard
  library does, so that a file read through a descriptor is never taken
  to have changed since it was examined by its name. A deletion
  judged by age or contents opens the file sharing reading alone, so that
  a file that any program holds open for writing is kept.
- **The platform rule**: `.DS_Store` and `._NAME` keep their protection on
  macOS (`sys.platform == "darwin"`). On every other platform, where only a
  Mac would read them, a `.DS_Store` is plain junk, and a `._NAME` beside a
  file that stays goes too if nothing has touched it for more than ten
  minutes (the newest of its times: Samba writes a fork after the header)
  and it is read with certainty as an AppleDouble file holding no resource
  fork with content: Samba's `vfs_fruit`, with which Linux servers serve
  Macs, keeps each file's resource fork in a `._NAME` file
  ([its manual](https://www.samba.org/samba/docs/current/man-html/vfs_fruit.8.html)),
  so one that holds a fork, or cannot be read with certainty, is kept. Read
  with certainty means a consistent table of entries, every byte of the
  file claimed by an entry that carries bytes and the fork the last entry
  (save the leftover of Samba's wiping of a blank fork), and a list of
  extended attributes, read only in an entry 9 at offset 50 that is the
  first of exactly two entries (where `dot_clean`, the kernel and Samba all
  read it), that names no `com.apple.ResourceFork`; at most its first
  64 KiB, and the 286 bytes of
  a placeholder fork, are read. Such a `._NAME` deleted takes with it the
  tags, Finder information and other attributes of its file, among them the
  quarantine attribute of a download, which Gatekeeper reads when the file
  is next opened on a Mac. `.AppleDouble` and `@eaDir`, which Netatalk and
  Synology DSM read on Linux, keep their protection everywhere.

The data holds 247 extensions (63 safe), 36 file names (19 safe), 67 folder
names (20 safe), 31 patterns (9 safe) and 2 folder patterns (folder patterns
are never safe: removing folders whole by pattern is a separate decision of
the project owner, and the data is refused if one is). A rule is safe only
if deleting a match can neither destroy data that exists nowhere else nor
stop a program from working, under **every** common meaning of the name:
`Cargo.lock`, SQLite `-wal` files, logs, backups, game saves and `.tmp`
files (which Word, KeePass and others can leave as the only copy of a
document) are therefore not safe: lock files, `-wal` files, logs and game
saves are never junk, backups are junk only with `unsafe=True`, and a
`.tmp` file only once it is old.

## What it promises

- **`remove_empty_dir` never removes anything that is not junk.** It checks
  the whole tree first (so a refused tree is left untouched, and the error
  names the first offending entry), then removes, checking every entry
  again; companions and describers go last, each after a fresh look at what
  they describe. On POSIX systems it works through directory descriptors and
  never follows a symbolic link, so a directory swapped for a link cannot
  redirect it, and a file system mounted in the tree is never entered.
  Before each unlink the folders from the parent of the target down are
  looked at, and the file's status is taken again (`os.stat` with
  `dir_fd`, never following a link) and compared with the one it was
  judged by: its identity, and for a file judged by its age or contents its
  times. What remains is the interval between that look and the unlink:
  POSIX has no call that unlinks a name only if it still names a given
  file, so a process that can write to the folder and renames another file
  over the name in that interval has that file unlinked in its place.
- A link given as the target is refused as a link with a trailing
  separator too (`link/`, `link/.`, and on Windows the same with a
  backslash), and nothing is removed: as POSIX resolves `link/`, the
  removal would take the directory that the link leads to and leave the
  link dangling (the owner's decision of 2nd December 2026: fail safe).
  `clean_dir`, which removes no folder, takes `link/` and `link/.` as POSIX
  resolves them, cleaning the directory that the link leads to, and the
  link stays; a link to a file so given is not a directory
  (`NotADirectoryError`, of the kind of the file), never "path does not
  exist". A `pathlib` path cannot carry a trailing separator
  (`Path("link/")` is `Path("link")`, the link itself), so give such a
  path as `str` or `bytes`. A target whose parent may be searched but not read is reached
  by opening that parent for search alone (`O_SEARCH` on macOS, `O_PATH` on
  Linux).
- **The folders of the operating system and of installed software are
  refused** as targets of `remove_empty_dir` and `clean_dir`, and so is
  every folder inside one (the owner's decision S2 of 2nd December 2026):
  on Windows the folder of Windows (as `GetSystemWindowsDirectoryW`,
  `SystemRoot` and `windir` give it), `Program Files`, `Program Files
  (x86)`, `Program Files (Arm)` and `ProgramData` (as `ProgramFiles`,
  `ProgramFiles(x86)`, `ProgramFiles(Arm)`, `ProgramW6432`, `ProgramData`
  and `ALLUSERSPROFILE` give them, and by their standard names on the
  system's drive: that of the folder of Windows, else of `SystemRoot`, else
  of `windir`, else `SystemDrive`, else `C:`); on macOS `/System`,
  `/Library`, `/usr`, `/bin`, `/sbin`, `/private`, `/Applications`, `/opt`
  and `/pkg`, except `/private/tmp`, `/private/var/tmp` and
  `/private/var/folders` (and so `/tmp`, `/var/tmp` and `$TMPDIR`); on
  Linux `/usr`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`, `/libx32`,
  `/etc`, `/boot`, `/opt`, `/var`, `/proc`, `/sys`, `/dev` and `/run`,
  except `/run/media`, `/run/user`, `/var/home`, `/var/mnt` and `/var/tmp`.
  On every platform an installation of Windows wherever it lies, told by
  its contents (a folder that holds `Windows\System32`, in any ASCII case:
  a Windows drive mounted under any name, WSL's `/mnt/c`, a second drive on
  Windows), has its root refused, as the root of the system is, and its
  `Windows`, `Program Files`, `Program Files (x86)`, `Program Files (Arm)`
  and `ProgramData` and everything inside them, as the folders of the
  system are; its users' folders stay cleanable; a walk passes by, or stops
  at, such a root. Home folders, other drives and mounted volumes stay
  cleanable. The target
  (a root of a drive, a volume or a share included) and every folder above
  it are compared with them by identity (which a link, a firmlink, a bind
  mount or a `subst` drive does not change) and by canonical path, before
  the target is listed; the refusal is a `JunkCleanerIOError` (`EINVAL`):
  "it is a folder of the operating system or of installed software (/usr),
  or lies inside one; clean or remove a folder of your own instead", the
  folder escaped as the programs print a path. A folder above the target
  that cannot be examined refuses it too: it fails closed. A walk never
  enters a folder with the identity of one of them: a removal that meets
  one stops, in the same words, and a cleaning passes it by. Where the path
  above the target is not where it lies: on Windows a target reached
  through a share of this computer (`\\localhost\C$\…`, its own name or
  `127.0.0.1` included) or through an administrative share that Windows
  itself makes, on any server (a drive's, such as `C$`, or `ADMIN$`,
  `PRINT$` or `IPC$`), is refused, to be cleaned by its local path on the
  computer that holds it (a hidden share that people make on another
  server, such as `\\nas\home$`, is a share like any other); on macOS and
  Linux a target on such a share mounted (`/Volumes/C$`, `/mnt/x`), told by
  the mount table on Linux (the kernel's client, `cifs` or `smb3`), by
  `statfs` on macOS (`smbfs`), and by the path below the folders of gvfs and
  kio-fuse, is refused too, naming the share and the mount but never a
  user or a password that the mount records, and a walk passes by, or stops
  at, such a share in the folder of gvfs or kio-fuse; it fails closed where
  `statfs` cannot describe the file system that holds the target, or
  describes an SMB share whose name cannot be read (on Linux, where the
  table cannot be read or holds no mount for the device, `statfs` is asked
  for the magic number of the kind of file system); on macOS a
  target below the data volume (`/System/Volumes/Data`) through a
  firmlinked folder is
  judged by the path it mirrors (`/System/Volumes/Data/Users/me` as
  `/Users/me`); and on Linux a target that a bind mount shows is judged at
  the path that its folder has on a mount of its whole file system
  (`/proc/self/mountinfo`), and refused, where no such mount shows it, on
  the device of one of the folders. A directory hard link of HFS+ (Time
  Machine's alone) is not seen. As the Rust crate decides.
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
  that the removal cannot share, or is deleting and still holds; one on a
  write-protected medium or a read-only share; and, on a network share, FAT
  or exFAT, where a deletion takes effect only once every program has
  closed the file, a file that another program has open. **The check, and
  so `check_removable`, changes nothing at all**: it opens each entry as
  the deletion will, and closes it again, and never asks the system to
  delete, to mark or to write anything, whatever interrupts it. What only
  an attempt to delete can learn is therefore not foreseen: a junk file
  that a running program has loaded (a DLL that an installer extracted),
  and another program's opportunistic lock that the deletion would have to
  break and that the program does not let go of. The removal meets them,
  says so in the words of the Rust crate, and stops part-way
  (`IncompleteRemovalError`), having removed only junk. The path-based
  backend that Windows used before remains, for the tests.
- No folder being emptied may leave its place: on Windows the removal pins
  every folder it holds, so that no other program can rename, move or
  delete it until the removal lets it go (a Samba server, which most NAS
  devices run, holds the folders against its other SMB clients only);
  elsewhere, before every deletion, the parent of the target must still lie
  where it was found, and every folder below it must still be the folder
  under its name. A folder moved out of the tree is never emptied where it
  went. On Windows a file another program holds is waited for briefly, and
  a deletion that another program's opportunistic lock holds is made on a
  thread of its own and cancelled after about a tenth of a second (five
  seconds on a network share, whose server may be slow), so that neither a
  lock nor Ctrl+C is kept waiting, but by a program on a server, which the
  cancellation of a deletion over the network waits for; the walk waits for
  that thread through no lock written in Python, so that no Ctrl+C can ever
  deadlock the two, and never closes a handle that a deletion may still be
  using, however many interrupts arrive; only a deletion that has taken
  effect is counted. Whether the target lies inside a folder listed
  as unsafe (a volume's Trash) is decided on the path the system reads back
  from the opened parent, or else on its canonical path once that is shown
  to be the parent's, never on the path as typed. On Windows the path given
  is read as Win32 reads it, unless it is verbatim (`\\?\`) or in the form
  of the NT namespace (`\??\`).
- A folder listed as unsafe (a Trash, a recycle bin, a snapshot or version
  store) is never removed, nor anything inside it, but for one place: inside
  a junk folder, where everything is junk, whatever it is called (the
  owner's decision). Elsewhere it is refused under any ASCII spelling of its
  name (`.trashes` for `.Trashes`) wherever the removal meets it, and as
  the folder to remove also by its identity, which catches spellings that
  ASCII case cannot (a long s on a volume that folds Unicode case, an 8.3
  short name on Windows).
- Without `recursive`, any ordinary subdirectory, even an empty one, blocks
  the removal; junk folders (`__pycache__`) and describer folders
  (`.AppleDouble`, `@eaDir`) met inside the tree are removed whole either
  way, and one named as the folder to remove is judged entry by entry.
- A removal that is interrupted part-way (the tree changed, another
  program opened one of its entries in a way that the removal cannot share,
  or the system refused something that could not be predicted) raises
  `IncompleteRemovalError` with the count of what was removed, all of it
  junk.

## `clean_dir`

`clean_dir` removes the junk files of a directory and nothing else: **no
directory is ever removed**, the target included, even an empty one.
Without `recursive` only the target's own entries are judged; with it,
every folder of the tree is entered, except a folder listed as unsafe
(never entered, in any ASCII spelling of its name, unless it lies inside a
junk folder), a folder on another file system and a link. In a junk folder
(`__pycache__`) met below the target every file goes, whatever its name,
and every folder is entered and stays; a junk folder named as the target is
judged entry by entry. A describer is judged whole: a `.DS_Store`, on
macOS, goes only once everything else in its folder is gone or is junk (a
junk file whose deletion failed counts as junk, and stays, reported) and
the folder holds no subfolder; `.AppleDouble` and `@eaDir` are emptied, and
kept, only so. The companion of a folder stays, as every folder does. The
root of the system is refused, under any path that leads to it (a bind
mount of `/`), and so is macOS's data volume, `/System/Volumes/Data`, and
a folder of the operating system or of installed software, or one inside
it (above); a folder with the identity of one of those is never entered. A
file that cannot be removed, a folder that cannot be entered, and one that
moves while it is cleaned ("it was moved or replaced while it was being
cleaned") are passed by, and the cleaning carries on; it ends by raising
`IncompleteCleanError` with what it removed and every failure. That is the
deliberate difference from `remove_empty_dir`, which stops at the first
failure that its check could not foresee. `check_clean` opens, reads and
closes, and changes nothing; off macOS it reads the `._NAME` files that a
cleaning would read, and it reports a folder that may not be written in
the system's own words (`Permission denied`).

> **Why `clean_dir` on a Mac keeps a `.DS_Store` beside files that stay.**
> A `.DS_Store` holds the view settings of its folder (icon positions, sort
> order, window size) and the Finder comments of the files and folders in
> it, and it is the only copy of those comments that the Finder reads. A
> second copy of each comment stays in the extended attribute
> `com.apple.metadata:kMDItemFinderComment` of its file, but the Finder
> does not read it: delete the `.DS_Store`, and the comments are gone from
> the Finder. So on a Mac a `.DS_Store` goes only once everything else in
> its folder is gone or is junk, and the folder holds no subfolder. **On
> every other platform, where only a Mac would read it, a `.DS_Store` is
> plain junk and always goes.**

## Changes in 0.4.0

### What is deleted by default changes

**With no option set, 0.4.0 deletes files that 0.3.x kept, and keeps files
that 0.3.x deleted.** No call breaks in Python (in Rust the way the options
are passed changes, and a `match` on `NameVerdict` needs a wildcard arm),
but anyone whose scripts defer to jetsam or junk-cleaner should read this
before upgrading.

**Deleted by default now, which 0.3.x kept:**

- **`.tmp` files not modified for more than 30 days** (their age is the
  time since their last modification, the owner's decision 15). So
  `remove_empty_dir` (`remove-empty-dir`) now removes folders that it used
  to refuse because of an old `.tmp` file in them, and `is_junk_file`
  answers `True` for such a file. On Windows a file on the system's list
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
  `is_junk_file` answers `False`, `classify` `Verdict.PENDING_REBOOT`, a
  removal that meets one stops, and a cleaning keeps it.

**Refused now, which 0.3.x accepted:** the folders of the operating system
and of installed software, and every folder inside one, as the target of
`remove_empty_dir`, `check_removable`, `clean_dir` and `check_clean` (the
owner's decision S2 of 2nd December 2026; the lists are under
[What it promises](#what-it-promises)). 0.3.x refused only `/` and the root
of the drive of Windows, and only for a cleaning. The refusal is a
`JunkCleanerIOError` (`EINVAL`), as the root's.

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

### The rest

The `unsafe` option, `.tmp` files judged by their age, the platform rule
for the metadata of macOS (with the reading of a `._NAME` off macOS, and
its quiet period of ten minutes), `clean_dir` and `check_clean` with
`CleanOutcome` (`removed`, `files_removed`, `unsafe_suspended`) and
`IncompleteCleanError`, the verdict `Verdict.PENDING_REBOOT` and the
reasons `NonJunkReason.PENDING_REBOOT` (a file on Windows' list of files
to rename or delete at the next restart) and
`NonJunkReason.UNSAFE_SUSPENDED` (a file that the unsafe option would let
go, while that list cannot be read), and the new fields of `Rule`. The
list is read through ctypes (`RegGetValueW`), both of its values, at any
size up to 64 MiB. The notes and evidence of 43 rules of the data, and the
header of its list of extensions, are corrected, changing no verdict; the
pattern `*.un~` is new. Before its release 0.4.0 had a hostile review by
six independent reviewers, whose findings, all fixed or documented, the
README of the jetsam repository lists with every other change; for this
package they include `str` paths that the file system cannot encode (which
raised `UnicodeEncodeError`), interrupts that could lose a directory's
descriptor, and the misleading `ENOSPC` of a path deeper than macOS can
report.

## Limits

- **Interrupts.** Whatever a signal handler raises propagates from every
  function as it was raised, a `TimeoutError` without an error number
  included (`TimeoutError()` or `TimeoutError("timed out")`), as does an
  `OSError()` without arguments: neither is ever taken for a failure of the
  file system, recorded, or answered with `False` (they were, before the
  second review of 0.4.0). Any other `OSError` that a handler raises, with
  words (`OSError("Couldn't open device!")`, as the documentation of
  `signal` shows) or an error number, cannot be told from the errors that
  the system and the standard library raise for a path (Windows'
  `realpath` raises `OSError("_getfinalpathname: embedded null character
  in path")`), and is reported as the failure it looks like. Every
  directory that a removal or a cleaning opens is
  closed exactly once, whatever single interrupt (`KeyboardInterrupt`, or
  whatever a signal handler raises) arrives, wherever it arrives: in at
  least 8,000 runs under real signals on each of Python 3.11 to 3.14,
  19,078 of them interrupted, no descriptor was lost. Python offers no way
  to keep an interrupt out of every instruction, so a second interrupt at
  the very instant at which the clean-up turns back to its closing, after
  a first, can still leave the directories that it had not closed open, as
  can a frame-evaluation hook (PEP 523, which some debuggers install).
- **Paths longer than macOS can report.** macOS cannot read back the path
  of a folder deeper than 1,024 bytes, and answers `ENOSPC` ("No space left
  on device"). A target below such a folder is refused, removing nothing,
  never as a full disk, with `errno` `ENAMETOOLONG`: given from a current
  folder that lies that deep (`"t"`, `"."`, `"x/.."`), in the words "its
  path is longer than macOS can report (MAXPATHLEN: 1,024 bytes, the
  terminating NUL included)"; given by its full path, longer than macOS
  takes, in the system's words, "File name too long". The Rust programs
  say the same.
- **Paths that cannot be encoded.** A `str` path holding a lone surrogate,
  which no name of POSIX can hold, is refused by every function that takes
  a path with a `JunkCleanerIOError` (`EINVAL`) naming the path given: "the
  path cannot be encoded as the file system stores names"; the look-ups of
  names (`find_extension`, `find_filename`, `find_directory`, as
  `classify_name`) take it as the bytes that Windows would store, and
  never raise.
- **The folders of the system are those listed** under
  [What it promises](#what-it-promises), and no others: software installed
  elsewhere (`/home/linuxbrew`, `~/Applications`,
  `%LOCALAPPDATA%\Programs`, a `Program Files` on another drive than the
  system's) is cleaned and removed as any folder of one's own, and on
  platforms other than Windows, macOS and Linux no folder is refused but
  the root of the system.
- **Installations of Windows are told by their contents.** One whose folder
  of Windows is renamed, or holds no `System32`, is cleaned as any folder; a
  copy of one kept as a backup is refused as the running system would be.
- **Mounted shares that are not seen.** Other FUSE clients than gvfs and
  kio-fuse, a share mounted in another mount namespace, and a share of this
  computer reached through one of its own network addresses other than the
  loopback's are shares like any other (see the README of the repository).
- **Another system's Windows disk.** Only the running system's list of
  reboot operations is known, so cleaning a Windows disk from elsewhere
  (Linux, macOS, WSL, another installation of Windows) can delete an
  installer's files queued for that system's next restart; this is
  documented, not mitigated, by the owner's decision.

## Exceptions

All derive from `JunkCleanerError`: `PathNotFoundError` (also a
`FileNotFoundError`), `NotADirectoryError` (also the built-in; import it by
name, as `from junk_cleaner import *` leaves it out so as not to hide the
built-in), `NotAFileError`, `ContainsNonJunkError` (`path`, `entry_name`,
`reason`, `rule`, `kind`), `JunkCleanerIOError` (also an `OSError`),
`IncompleteRemovalError` (`removed`, with the cause as `__cause__`),
`IncompleteCleanError` (`cleaned`, a `CleanOutcome`, and `failures`, the
errors met) and `DataError`. All of them survive `pickle` with their
attributes and their messages, so they cross the boundary of a
`ProcessPoolExecutor`. The chained `__cause__` does not, as for every
Python exception: an `IncompleteRemovalError` unpickled has none, and one
raised in a pool's worker reaches the caller with the worker's traceback
as its `__cause__` (a `concurrent.futures.process._RemoteTraceback`),
whose text holds the cause's type and message, never the cause itself.
The failures of an `IncompleteCleanError` are attributes, and cross with
it.

## More

The README of the jetsam repository documents the decision rules in full,
the safety policy and every safe and overridable rule, the removal and
cleaning algorithms and their guarantees, the platform rule, the data
schema and how to contribute to it, the platforms tested, and the known
limitations.

## Supporting junk-cleaner

junk-cleaner is free software in both senses of the word: free as in
freedom, under the GNU General Public License, and free as in free beer, at
no cost to anyone. If you find it useful, and would like to support its
further development, a donation in Bitcoin is warmly welcomed, though never
expected:

`bc1q2uwxq38qy8430rk80w5qppg2zf8fug8684je54`

## Licence

GNU General Public License, version 3 or later. See `LICENSE`.
