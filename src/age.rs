/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The age of a file: the time since its last modification (or, where
 * Windows' list of reboot operations cannot be read, since the newest of its
 * modification, change and creation times), by which the rules that carry
 * junk-after-hours and overridable-after-hours (data schema 5) judge it.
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

//! The age of a file (the owner's decisions 9 and 15 of 2nd December 2026).
//!
//! A file's age is the time since its **last modification** (the owner's
//! decision 15, replacing the newest of its times, which decision 9 had
//! settled by default). Copying tools (Explorer, the Finder, `rsync -a`)
//! keep the modification time, and give the copy new change and creation
//! times, so a copied old `.tmp` is old; a file still being written is
//! young, however long ago it was created. The access time is never looked
//! at, since reading a file (a backup, an indexer, a virus scanner) changes
//! it. A time in the future makes the file young, and so does a file whose
//! modification time is not known: the judgement fails closed.
//!
//! The case that made `.tmp` unsafe, an installer's library staged as a
//! `.tmp` with the build date of the library as its modification time and
//! renamed into place at the next restart, is met by Windows' own list of
//! those renames, on which no file is junk (see `crate::pending`). Where
//! that list cannot be read, the age of every file of the call is the time
//! since the **newest** of its modification, status-change (Unix `ctime`;
//! Windows' change time) and creation times, which such a library's fresh
//! change and creation times keep young (`AgeBy::Newest`).
//!
//! The current time is an input of the judgement (see
//! [`Judge`](crate::is_junk::Judge)), so that every age is tested with fixed
//! times; only the public functions read the clock.

use std::fs;
use std::path::Path;
#[cfg(any(unix, test))]
use std::time::UNIX_EPOCH;
use std::time::{Duration, SystemTime};

/// The number of seconds in an hour, by which the hours of the data are
/// turned into durations.
const SECONDS_PER_HOUR: u64 = 3_600;

/// The time that a Unix timestamp names: `seconds` since 1st January 1970
/// (negative before it) and `nanoseconds` more, as `stat` gives them; `None`
/// where it cannot be represented.
#[cfg(any(unix, test))]
pub(crate) fn unix_time(seconds: i64, nanoseconds: i64) -> Option<SystemTime> {
    let fraction = Duration::from_nanos(u64::try_from(nanoseconds).ok()?);
    let whole = Duration::from_secs(seconds.unsigned_abs());
    if seconds >= 0 {
        UNIX_EPOCH.checked_add(whole)?.checked_add(fraction)
    } else {
        UNIX_EPOCH.checked_sub(whole)?.checked_add(fraction)
    }
}

/// The newest of `times`, those that are known; `None` if none is.
pub(crate) fn newest(times: impl IntoIterator<Item = Option<SystemTime>>) -> Option<SystemTime> {
    times.into_iter().flatten().max()
}

/// The number of seconds between 1st January 1601, the epoch of Windows'
/// `FILETIME`, and 1st January 1970, the Unix epoch.
#[cfg(test)]
const FILETIME_EPOCH_SECONDS: u64 = 11_644_473_600;

/// Whether `time` lies after 1st January 1601: on Windows, a `FILETIME` of
/// 0 (that moment, which a file system that keeps no time reports) or of
/// 2^63 or more (which the standard library reads as before it) names no
/// time (review finding F6). The standard library's times are read only by
/// the tests on Windows (the judgements read the engine's there: see
/// [`of_file`]), so it is compiled for the tests, on every platform.
#[cfg(test)]
pub(crate) fn after_1601(time: SystemTime) -> bool {
    UNIX_EPOCH
        .checked_sub(Duration::from_secs(FILETIME_EPOCH_SECONDS))
        .is_none_or(|epoch| time > epoch)
}

/// A time that the standard library gives of a file, unless it names no
/// time: on Windows one at or before 1st January 1601 (see `after_1601`);
/// elsewhere every time is one. A time that names none is unknown, which
/// makes the file young (it fails closed).
#[cfg(any(not(windows), test))]
pub(crate) fn known(time: Option<SystemTime>) -> Option<SystemTime> {
    #[cfg(windows)]
    {
        time.filter(|&time| after_1601(time))
    }
    #[cfg(not(windows))]
    {
        time
    }
}

/// The newest of the times that the standard library gives of a file
/// (`metadata`, read without following links): its modification time, its
/// creation time where the system records it, and on Unix its status-change
/// time, each that is known (see [`known`]). The standard library gives no
/// change time on Windows, so there the modification and creation times
/// decide; the judgements of a file on disk take the engine's times there
/// instead (see [`of_file`]).
#[cfg(any(not(windows), test))]
pub(crate) fn of_metadata(metadata: &fs::Metadata) -> Option<SystemTime> {
    #[cfg(unix)]
    let changed = {
        use std::os::unix::fs::MetadataExt;
        unix_time(metadata.ctime(), metadata.ctime_nsec())
    };
    #[cfg(not(unix))]
    let changed = None;
    newest([
        known(metadata.modified().ok()),
        known(metadata.created().ok()),
        changed,
    ])
}

/// The modification time and the newest time of a file, from what the
/// standard library gives of it (`metadata`; see [`of_metadata`]).
#[cfg(any(not(windows), test))]
pub(crate) fn of_status(metadata: &fs::Metadata) -> (Option<SystemTime>, Option<SystemTime>) {
    (known(metadata.modified().ok()), of_metadata(metadata))
}

/// The modification time and the newest time of the file at `path`, whose
/// status the standard library gave as `metadata`, as every judgement of a
/// file on disk reckons its age: on Windows from the engine's status of the
/// path (`FileBasicInfo`, whose change time the standard library does not
/// give), as a removal and a cleaning reckon it, so that the classification
/// and they never give two answers (review finding F5); both unknown (the
/// file young) where it cannot be had. Elsewhere from `metadata`.
pub(crate) fn of_file(
    path: &Path,
    metadata: &fs::Metadata,
) -> (Option<SystemTime>, Option<SystemTime>) {
    #[cfg(windows)]
    {
        let _ = metadata;
        crate::remove_empty::status_at(path)
            .map_or((None, None), |meta| (meta.modified, meta.newest))
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        of_status(metadata)
    }
}

/// The age of a file whose newest time is `newest`, at `now`: `None` if no
/// time is known, or if the newest lies in the future (the file is then
/// taken to be young: the judgement fails closed).
pub(crate) fn age(newest: Option<SystemTime>, now: SystemTime) -> Option<Duration> {
    now.duration_since(newest?).ok()
}

/// Whether a file of age `age` is older than `hours` hours, a threshold of
/// a rule (`None`: the rule gives none, and no file is old enough). A file
/// of unknown age is never old.
pub(crate) fn older_than(age: Option<Duration>, hours: Option<u64>) -> bool {
    match (age, hours) {
        (Some(age), Some(hours)) => {
            age > Duration::from_secs(hours.saturating_mul(SECONDS_PER_HOUR))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    //! Tests of the age of files.

    use super::*;

    /// Unix timestamps name the times they say, before 1970 too, and those
    /// that cannot be represented name none.
    #[test]
    fn unix_timestamps_are_read() {
        assert_eq!(unix_time(0, 0), Some(UNIX_EPOCH));
        assert_eq!(unix_time(10, 5), Some(UNIX_EPOCH + Duration::new(10, 5)));
        assert_eq!(
            unix_time(-10, 5),
            Some(UNIX_EPOCH - Duration::from_secs(10) + Duration::from_nanos(5))
        );
        assert_eq!(unix_time(0, -1), None);
    }

    /// The newest of several times is the latest known; none known is none.
    #[test]
    fn the_newest_time_decides() {
        let early = UNIX_EPOCH + Duration::from_secs(10);
        let late = UNIX_EPOCH + Duration::from_secs(20);
        assert_eq!(newest([Some(early), None, Some(late)]), Some(late));
        assert_eq!(newest([None, None]), None);
    }

    /// The age is the time since the newest; a future time, or none, makes
    /// a file young; a file is old only past the threshold, never at it.
    #[test]
    fn ages_fail_closed() {
        let now = UNIX_EPOCH + Duration::from_secs(10 * 3_600);
        let made = UNIX_EPOCH + Duration::from_secs(3_600);
        assert_eq!(age(Some(made), now), Some(Duration::from_secs(9 * 3_600)));
        assert_eq!(age(Some(now + Duration::from_secs(1)), now), None);
        assert_eq!(age(None, now), None);
        let nine = Some(Duration::from_secs(9 * 3_600));
        assert!(older_than(nine, Some(8)));
        assert!(!older_than(nine, Some(9)), "at the threshold, not past it");
        assert!(!older_than(nine, Some(10)));
        assert!(!older_than(nine, None));
        assert!(!older_than(None, Some(1)));
    }

    /// Only a time after 1st January 1601 is a time of Windows: that moment
    /// itself (a `FILETIME` of 0) and anything before it (one of 2^63 or
    /// more, as the standard library reads it) name none; elsewhere every
    /// time is one.
    #[test]
    fn times_of_windows_begin_after_1601() {
        // Built with checked arithmetic: Windows' own times cannot lie
        // before 1601, and a moment before it is tested where it can be.
        let epoch = UNIX_EPOCH
            .checked_sub(Duration::from_secs(FILETIME_EPOCH_SECONDS))
            .expect("1st January 1601 is a time of every platform");
        assert!(!after_1601(epoch));
        // A function, not a closure, judges it: on Windows there is no such
        // moment, and nothing of this test is left unrun there.
        assert!(
            !epoch
                .checked_sub(Duration::from_secs(1))
                .is_some_and(after_1601)
        );
        assert!(after_1601(epoch + Duration::from_nanos(100)));
        assert!(after_1601(UNIX_EPOCH));
        assert_eq!(known(None), None);
        assert_eq!(known(Some(UNIX_EPOCH)), Some(UNIX_EPOCH));
        #[cfg(windows)]
        assert_eq!(known(Some(epoch)), None);
        #[cfg(not(windows))]
        assert_eq!(known(Some(epoch)), Some(epoch));
    }

    /// A file just made is young by the times the standard library gives,
    /// and by those of the judgements of a file on disk (on Windows the
    /// engine's, the change time with them), which agree with them where
    /// both are given; a path that cannot be examined has none there.
    #[test]
    fn files_on_disk_have_times() {
        let folder = tempfile::tempdir().expect("a temporary directory");
        let file = folder.path().join("x.tmp");
        fs::write(&file, b"").expect("create a file");
        let metadata = fs::symlink_metadata(&file).expect("its metadata");
        let newest = of_metadata(&metadata).expect("a time");
        let now = SystemTime::now();
        assert!(age(Some(newest), now + Duration::from_secs(60)).is_some());
        assert!(!older_than(age(Some(newest), now), Some(1)));
        let (modified, judged) = of_file(&file, &metadata);
        assert_eq!(modified, of_status(&metadata).0);
        assert!(judged >= Some(newest), "{judged:?} {newest:?}");
        #[cfg(windows)]
        assert_eq!(
            of_file(&folder.path().join("missing"), &metadata),
            (None, None)
        );
    }
}
