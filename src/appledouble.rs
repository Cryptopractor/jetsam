/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The reading of an AppleDouble file (a ._NAME): whether it holds a
 * resource fork that carries content, decided from its bytes alone, failing
 * closed (the owner's decision 14 of 2nd December 2026).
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

//! Whether an `AppleDouble` file (a `._NAME`) holds a resource fork that
//! carries content: a pure function of its bytes.
//!
//! # Why a `._NAME` is read at all
//!
//! On macOS a `._NAME` keeps its companion protection: it is junk only once
//! `NAME` is gone or is junk itself. On every other platform it was to be
//! plain junk (decision 7), since only a Mac reads it; but Samba's module
//! for Macs, `vfs_fruit`, the standard way a Linux server or NAS serves
//! Macs, stores each file's resource fork in a `._NAME` file on the server
//! by default (`fruit:resource = file`), hidden from the clients. So, off
//! macOS, a `._NAME` beside a live file is junk only when its bytes are
//! read with certainty as `AppleDouble` and hold no resource fork that
//! carries content; anything else keeps it (the owner's decision 14 of 2nd
//! December 2026; see
//! <https://www.samba.org/samba/docs/current/man-html/vfs_fruit.8.html>).
//!
//! # The format
//!
//! `AppleDouble` (Apple's `AppleSingle/AppleDouble` format; RFC 1740 describes
//! version 1): a header of 26 bytes, big-endian — the magic `0x00051607`
//! (4 bytes), the version `0x00010000` or `0x00020000` (4 bytes), a filler
//! of 16 bytes (macOS writes `Mac OS X` and spaces there; it is not
//! checked) and a 16-bit count of entries — then, for each entry, its ID,
//! its offset and its length, 32 bits each. Entry 2 is the resource fork.
//!
//! # The verdict, failing closed
//!
//! [`examine`] answers [`Fork::Empty`] only when the file is read with
//! certainty as `AppleDouble` and has no entry 2, or an entry 2 of length 0;
//! [`Fork::Placeholder`] when entry 2 is exactly as long as the placeholder
//! that macOS writes for an empty fork ([`BLANK_FORK`], 286 bytes), which
//! is empty only if those bytes are the placeholder's, every one ([`is_blank`]
//! tells, once the caller has read them); and [`Fork::Kept`] in every other
//! case: a resource fork with content; a magic or version not listed; a
//! count, an offset or a length that is inconsistent, overlaps the header,
//! the table or another entry, or runs past the end of the file; a file
//! shorter than its header or its table; bytes read that do not agree with
//! the length of the file. Nothing here can panic, whatever the bytes.

/// The most bytes that the judgement of a `._NAME` reads from its start:
/// 64 KiB, enough for the header and the table of every file that macOS or
/// Samba writes (macOS writes two entries; the table of the most entries a
/// 16-bit count allows, 65,535, would need 786,446 bytes, and such a file
/// is kept, unread, as no real `AppleDouble` file holds one).
pub(crate) const HEAD_LIMIT: usize = 65_536;

/// The resource fork that macOS writes for a file that has none, "This
/// resource fork intentionally left blank", 286 bytes: an empty resource
/// map, whose only content is that sentence.
///
/// The bytes are those of the array `empty_resourcefork` of Samba's
/// `source3/lib/adouble.c`, at the tag `samba-4.21.0` (commit
/// `1c7d4b5b388ae2647732ed54834d5547a8c1357a`),
/// <https://github.com/samba-team/samba/blob/samba-4.21.0/source3/lib/adouble.c>,
/// which Samba compares, byte for byte, with the fork of a `._NAME` to
/// tell this placeholder from a real fork (`ad_convert_blank_rfork`, the
/// option `fruit:wipe_intentionally_left_blank_rfork` of `vfs_fruit`).
/// They were extracted from that file by a program, never typed: bytes 16
/// to 61 hold the sentence in ASCII, followed by three spaces.
pub(crate) const BLANK_FORK: [u8; 286] = [
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1E, //
    0x54, 0x68, 0x69, 0x73, 0x20, 0x72, 0x65, 0x73, //
    0x6F, 0x75, 0x72, 0x63, 0x65, 0x20, 0x66, 0x6F, //
    0x72, 0x6B, 0x20, 0x69, 0x6E, 0x74, 0x65, 0x6E, //
    0x74, 0x69, 0x6F, 0x6E, 0x61, 0x6C, 0x6C, 0x79, //
    0x20, 0x6C, 0x65, 0x66, 0x74, 0x20, 0x62, 0x6C, //
    0x61, 0x6E, 0x6B, 0x20, 0x20, 0x20, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1E, //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x1C, 0x00, 0x1E, 0xFF, 0xFF,
];

/// The magic number of an `AppleDouble` file (`0x00051607`); `AppleSingle`'s
/// (`0x00051600`) and every other is refused.
const MAGIC: u32 = 0x0005_1607;

/// The versions of `AppleDouble` that are read: version 1 (RFC 1740) and
/// version 2, which macOS and Samba write.
const VERSIONS: [u32; 2] = [0x0001_0000, 0x0002_0000];

/// The length of the header: magic (4), version (4), filler (16) and the
/// count of entries (2).
const HEADER_LENGTH: usize = 26;

/// The length of one entry of the table: ID, offset and length, 32 bits
/// each.
const ENTRY_LENGTH: usize = 12;

/// The ID of the entry that holds the resource fork.
const RESOURCE_FORK: u32 = 2;

/// What the bytes of a `._NAME` say of its resource fork, as [`examine`]
/// reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fork {
    /// Read with certainty as `AppleDouble`, with no resource fork that
    /// carries content: no entry 2, or an entry 2 of length 0.
    Empty,
    /// Read with certainty as `AppleDouble`, with an entry 2 exactly as long
    /// as [`BLANK_FORK`], at `offset`: empty only if those bytes are the
    /// placeholder's, which the caller reads and compares ([`is_blank`]).
    Placeholder {
        /// Where the 286 bytes of entry 2 begin in the file.
        offset: u64,
    },
    /// Everything else: a resource fork with content, or a file that cannot
    /// be read with certainty as `AppleDouble`. The `._NAME` is kept.
    Kept,
}

/// The big-endian `u32` of `bytes` at `offset`, if the four bytes are
/// there.
fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let four: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(four))
}

/// The big-endian `u16` of `bytes` at `offset`, if the two bytes are there.
fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let two: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u16::from_be_bytes(two))
}

/// What the `AppleDouble` file whose first bytes are `head` and whose length
/// is `size` says of its resource fork (see the module docs), failing
/// closed: [`Fork::Empty`] or [`Fork::Placeholder`] only for a file read
/// with certainty, [`Fork::Kept`] for anything else.
///
/// `head` must be exactly the first `min(size, HEAD_LIMIT)` bytes of the
/// file: bytes that do not agree with the length (more than the file holds,
/// or fewer than it should give) are themselves a reason to keep it, since
/// the file changed between the two looks or was not read in full.
pub(crate) fn examine(head: &[u8], size: u64) -> Fork {
    decode(head, size).unwrap_or(Fork::Kept)
}

/// [`examine`], with every refusal as `None`, so that each check is one
/// `?` or one early return, and nothing in it can panic.
fn decode(head: &[u8], size: u64) -> Option<Fork> {
    // The head must be the first min(size, HEAD_LIMIT) bytes, exactly.
    let expected = usize::try_from(size).map_or(HEAD_LIMIT, |size| size.min(HEAD_LIMIT));
    if head.len() != expected {
        return None;
    }
    // The header: magic, version, the filler (not checked) and the count.
    if u32_at(head, 0)? != MAGIC || !VERSIONS.contains(&u32_at(head, 4)?) {
        return None;
    }
    let count = usize::from(u16_at(head, 24)?);
    // The table must lie wholly within the bytes read (and so within the
    // file, which is at least as long).
    let table_end = HEADER_LENGTH.checked_add(count.checked_mul(ENTRY_LENGTH)?)?;
    if table_end > head.len() {
        return None;
    }
    let table_end = u64::try_from(table_end).ok()?;
    // Every entry: (ID, offset, length). The ranges of the entries that
    // carry bytes, to be checked for overlaps once all are read.
    let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(count);
    let mut fork: Option<(u64, u64)> = None;
    for index in 0..count {
        let at = HEADER_LENGTH + index * ENTRY_LENGTH;
        let id = u32_at(head, at)?;
        let offset = u64::from(u32_at(head, at + 4)?);
        let length = u64::from(u32_at(head, at + 8)?);
        // ID 0 is no entry of the format.
        if id == 0 {
            return None;
        }
        if length > 0 {
            let end = offset + length;
            // An entry's bytes may not lie in the header or the table, run
            // past the end of the file, or end beyond what 32-bit offsets
            // can name.
            if offset < table_end || end > size || end > u64::from(u32::MAX) {
                return None;
            }
            ranges.push((offset, end));
        }
        if id == RESOURCE_FORK {
            // A second resource fork is malformed: which one would count?
            if fork.is_some() {
                return None;
            }
            fork = Some((offset, length));
        }
    }
    // No two entries that carry bytes may overlap.
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[1].0 < pair[0].1) {
        return None;
    }
    Some(match fork {
        None | Some((_, 0)) => Fork::Empty,
        Some((offset, length)) if length == BLANK_FORK.len() as u64 => Fork::Placeholder { offset },
        Some(_) => Fork::Kept,
    })
}

/// Whether `bytes` are exactly the placeholder fork [`BLANK_FORK`], every
/// byte compared: the caller passes the bytes of entry 2 that
/// [`Fork::Placeholder`] names.
pub(crate) fn is_blank(bytes: &[u8]) -> bool {
    bytes == BLANK_FORK
}

#[cfg(test)]
mod tests {
    //! Tests of the reading of `AppleDouble` files: crafted files, every
    //! malformed header, truncation at every byte, and random input.

    use super::*;

    /// An `AppleDouble` file of `version` with the entries `(id, offset,
    /// length)`, the filler that macOS writes, and the bytes `body` after
    /// the table (the bytes of the entries).
    fn file(version: u32, entries: &[(u32, u32, u32)], body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MAGIC.to_be_bytes());
        bytes.extend_from_slice(&version.to_be_bytes());
        bytes.extend_from_slice(b"Mac OS X        ");
        let count = u16::try_from(entries.len()).expect("few entries");
        bytes.extend_from_slice(&count.to_be_bytes());
        for &(id, offset, length) in entries {
            bytes.extend_from_slice(&id.to_be_bytes());
            bytes.extend_from_slice(&offset.to_be_bytes());
            bytes.extend_from_slice(&length.to_be_bytes());
        }
        bytes.extend_from_slice(body);
        bytes
    }

    /// The verdict on a whole file of `bytes`.
    fn whole(bytes: &[u8]) -> Fork {
        examine(bytes, bytes.len() as u64)
    }

    /// The 32 bytes of Finder information, as entry 9.
    const FINDER: [u8; 32] = [0x11; 32];

    /// The placeholder is Samba's array: 286 bytes, the sentence in ASCII
    /// from byte 16, and its resource map at the end.
    #[test]
    fn the_placeholder_is_samba_s() {
        assert_eq!(BLANK_FORK.len(), 286);
        assert_eq!(
            &BLANK_FORK[16..62],
            b"This resource fork intentionally left blank   "
        );
        assert!(is_blank(&BLANK_FORK));
        assert!(!is_blank(&BLANK_FORK[..285]));
        assert!(!is_blank(&[0; 286]));
    }

    /// No resource fork, or one of length 0, is empty; a placeholder names
    /// its offset, and its bytes there are blank; a real fork is kept.
    #[test]
    fn forks_are_told_apart() {
        // Finder information alone (entry 9), right after the table.
        let finder_only = file(0x0002_0000, &[(9, 38, 32)], &FINDER);
        assert_eq!(whole(&finder_only), Fork::Empty);
        // An entry 2 of length 0, in either version.
        for version in VERSIONS {
            let empty = file(version, &[(9, 50, 32), (2, 82, 0)], &FINDER);
            assert_eq!(whole(&empty), Fork::Empty);
        }
        // The placeholder, read back at the offset named.
        let mut body = FINDER.to_vec();
        body.extend_from_slice(&BLANK_FORK);
        let placeholder = file(0x0002_0000, &[(9, 50, 32), (2, 82, 286)], &body);
        assert_eq!(whole(&placeholder), Fork::Placeholder { offset: 82 });
        assert!(is_blank(&placeholder[82..82 + 286]));
        // A real fork, of any other length.
        let mut body = FINDER.to_vec();
        body.extend_from_slice(&[0x42; 300]);
        let real = file(0x0002_0000, &[(9, 50, 32), (2, 82, 300)], &body);
        assert_eq!(whole(&real), Fork::Kept);
        let one = file(0x0002_0000, &[(2, 38, 1)], &[0]);
        assert_eq!(whole(&one), Fork::Kept);
        // A fork of 286 bytes that are not the placeholder: placeholder by
        // length, never blank by content.
        let mut body = FINDER.to_vec();
        body.extend_from_slice(&[0x42; 286]);
        let lookalike = file(0x0002_0000, &[(9, 50, 32), (2, 82, 286)], &body);
        assert_eq!(whole(&lookalike), Fork::Placeholder { offset: 82 });
        assert!(!is_blank(&lookalike[82..]));
    }

    /// The placeholder with any one of its 286 bytes changed is never
    /// blank.
    #[test]
    fn a_placeholder_changed_anywhere_is_not_blank() {
        for position in 0..BLANK_FORK.len() {
            let mut changed = BLANK_FORK;
            changed[position] ^= 0x01;
            assert!(!is_blank(&changed), "{position}");
            changed[position] = BLANK_FORK[position].wrapping_add(0x80);
            assert!(!is_blank(&changed), "{position}");
        }
    }

    /// A file shaped as macOS writes it: entry 9 at 50, 3,760 bytes long
    /// (Finder information and extended attributes), entry 2 at 3,810.
    #[test]
    fn files_shaped_as_macos_writes_them() {
        let attributes = vec![0x22; 3_760];
        let shaped = |length: u32, fork: &[u8]| {
            let mut body = attributes.clone();
            body.extend_from_slice(fork);
            file(0x0002_0000, &[(9, 50, 3_760), (2, 3_810, length)], &body)
        };
        assert_eq!(whole(&shaped(0, &[])), Fork::Empty);
        let blank = shaped(286, &BLANK_FORK);
        assert_eq!(whole(&blank), Fork::Placeholder { offset: 3_810 });
        assert!(is_blank(&blank[3_810..]));
        assert_eq!(whole(&shaped(4, b"data")), Fork::Kept);
    }

    /// Every kind of malformed header, table or entry is kept.
    #[test]
    fn malformed_files_are_kept() {
        let good = file(0x0002_0000, &[(9, 50, 32), (2, 82, 0)], &FINDER);
        assert_eq!(whole(&good), Fork::Empty);
        let with = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut bytes = good.clone();
            change(&mut bytes);
            whole(&bytes)
        };
        // A magic that is not AppleDouble's, AppleSingle's included.
        assert_eq!(with(&|bytes| bytes[3] = 0x00), Fork::Kept);
        assert_eq!(
            with(&|bytes| bytes[..4].copy_from_slice(&0x0005_1600_u32.to_be_bytes())),
            Fork::Kept
        );
        // A version not listed.
        for version in [0_u32, 0x0003_0000, 0x0001_0001] {
            assert_eq!(
                with(&|bytes| bytes[4..8].copy_from_slice(&version.to_be_bytes())),
                Fork::Kept,
                "{version:#x}"
            );
        }
        // A count of entries too large for the bytes read and the file.
        assert_eq!(with(&|bytes| bytes[25] = 9), Fork::Kept);
        assert_eq!(
            with(&|bytes| bytes[24..26].copy_from_slice(&u16::MAX.to_be_bytes())),
            Fork::Kept
        );
        // An entry of ID 0.
        assert_eq!(with(&|bytes| bytes[29] = 0), Fork::Kept);
        // An entry that overlaps the header or the table.
        assert_eq!(with(&|bytes| bytes[33] = 10), Fork::Kept);
        assert_eq!(with(&|bytes| bytes[33] = 49), Fork::Kept);
        // Two entries that overlap.
        let overlapping = file(0x0002_0000, &[(9, 50, 32), (2, 70, 20)], &[0; 52]);
        assert_eq!(whole(&overlapping), Fork::Kept);
        let nested = file(0x0002_0000, &[(9, 50, 40), (3, 60, 4)], &[0; 40]);
        assert_eq!(whole(&nested), Fork::Kept);
        // An entry that runs past the end of the file.
        assert_eq!(with(&|bytes| bytes[37] = 33), Fork::Kept);
        // An offset and a length whose sum overflows 32 bits: kept even in
        // a file long enough to hold it (the head read is then the limit).
        let mut overflowing = file(0x0002_0000, &[(9, 0xFFFF_FFF0, 0x20)], &[]);
        assert_eq!(whole(&overflowing), Fork::Kept);
        overflowing.resize(HEAD_LIMIT, 0);
        let huge = u64::from(u32::MAX) + 0x100;
        assert_eq!(examine(&overflowing, huge), Fork::Kept);
        let mut fitting = file(0x0002_0000, &[(9, 0xFFFF_FFD0, 0x20)], &[]);
        fitting.resize(HEAD_LIMIT, 0);
        assert_eq!(examine(&fitting, huge), Fork::Empty);
        // Two resource forks, whatever their lengths.
        let twice = file(0x0002_0000, &[(2, 50, 0), (2, 50, 0)], &[]);
        assert_eq!(whole(&twice), Fork::Kept);
        // Fewer bytes than the header.
        assert_eq!(whole(&good[..25]), Fork::Kept);
        assert_eq!(whole(&[]), Fork::Kept);
    }

    /// Bytes read that do not agree with the length of the file are kept:
    /// more than the file holds, fewer than it gives, or, for a file longer
    /// than the limit, other than the limit.
    #[test]
    fn heads_that_disagree_with_the_size_are_kept() {
        let good = file(0x0002_0000, &[(9, 50, 32), (2, 82, 0)], &FINDER);
        let size = good.len() as u64;
        assert_eq!(examine(&good, size), Fork::Empty);
        assert_eq!(examine(&good, size - 1), Fork::Kept);
        assert_eq!(examine(&good, size + 1), Fork::Kept);
        assert_eq!(examine(&good[..good.len() - 1], size), Fork::Kept);
        // A long file: the head is the limit, exactly; its entries may lie
        // beyond it, within the file.
        let mut long = file(0x0002_0000, &[(9, 50, 32), (2, 82, 286)], &FINDER);
        long.resize(HEAD_LIMIT, 0);
        let size = HEAD_LIMIT as u64 + 10;
        assert_eq!(examine(&long, size), Fork::Placeholder { offset: 82 });
        assert_eq!(examine(&long[..HEAD_LIMIT - 1], size), Fork::Kept);
        let far = file(0x0002_0000, &[(2, 70_000, 286)], &[]);
        let mut far_head = far.clone();
        far_head.resize(HEAD_LIMIT, 0);
        assert_eq!(
            examine(&far_head, 70_286),
            Fork::Placeholder { offset: 70_000 }
        );
        assert_eq!(examine(&far_head, 70_285), Fork::Kept);
    }

    /// A valid file whose entries reach its last byte, cut at every byte
    /// short of its end, is never empty: each cut loses something that the
    /// table promises.
    #[test]
    fn truncation_at_every_byte_is_kept() {
        let mut body = FINDER.to_vec();
        body.extend_from_slice(&BLANK_FORK);
        let placeholder = file(0x0002_0000, &[(9, 50, 32), (2, 82, 286)], &body);
        let empty = file(0x0002_0000, &[(9, 50, 32), (2, 82, 0)], &FINDER);
        for whole_file in [&placeholder, &empty] {
            assert_ne!(whole(whole_file), Fork::Kept);
            for length in 0..whole_file.len() {
                assert_eq!(whole(&whole_file[..length]), Fork::Kept, "{length}");
            }
        }
    }

    /// A small generator of pseudo-random numbers (splitmix64), seeded, so
    /// that the random tests are the same on every run and platform.
    struct Random(u64);

    impl Random {
        /// The next number.
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut mixed = self.0;
            mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            mixed ^ (mixed >> 31)
        }

        /// A number below `bound` (not zero).
        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }

        /// A byte.
        fn byte(&mut self) -> u8 {
            self.next().to_le_bytes()[0]
        }
    }

    /// What the independent reading of a file finds (see [`fork_of`]).
    #[derive(Debug, PartialEq, Eq)]
    enum Reading {
        /// No magic, no version read, or a table that the bytes do not
        /// hold.
        Unreadable,
        /// No entry 2.
        NoFork,
        /// The offset and the length of the last entry 2 of the table.
        Fork(u64, u64),
    }

    /// An independent, simple reading of entry 2 in a file of `bytes`: what
    /// a verdict of `examine` claims is checked against it.
    fn fork_of(bytes: &[u8]) -> Reading {
        let word = |at: usize| -> Option<u32> {
            Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
        };
        let read = || -> Option<Reading> {
            if word(0)? != MAGIC || !VERSIONS.contains(&word(4)?) {
                return None;
            }
            let count = usize::from(u16::from_be_bytes(bytes.get(24..26)?.try_into().ok()?));
            let mut found = Reading::NoFork;
            for index in 0..count {
                let at = 26 + 12 * index;
                if word(at)? == 2 {
                    found = Reading::Fork(u64::from(word(at + 4)?), u64::from(word(at + 8)?));
                }
            }
            Some(found)
        };
        read().unwrap_or(Reading::Unreadable)
    }

    /// Checks a verdict on a whole file of `bytes` against the independent
    /// reading: empty only with no entry 2 or one of length 0, a
    /// placeholder only with an entry 2 of 286 bytes at its offset, within
    /// the file.
    fn agrees(bytes: &[u8]) {
        match whole(bytes) {
            Fork::Kept => {}
            Fork::Empty => {
                let fork = fork_of(bytes);
                assert!(
                    matches!(fork, Reading::NoFork | Reading::Fork(_, 0)),
                    "{fork:?}"
                );
            }
            Fork::Placeholder { offset } => {
                assert_eq!(fork_of(bytes), Reading::Fork(offset, 286));
                assert!(offset + 286 <= bytes.len() as u64);
            }
        }
    }

    /// Random input never makes `examine` panic, and every verdict it
    /// gives agrees with an independent reading: random bytes of random
    /// lengths, random headers with random tables, and single-byte
    /// mutations of valid files.
    #[test]
    fn random_input_is_read_safely() {
        let mut random = Random(0x0004_0000_2026_1202);
        // The independent reading finds nothing in what is not AppleDouble.
        assert_eq!(fork_of(b"not AppleDouble at all"), Reading::Unreadable);
        assert_eq!(fork_of(&file(0x0003_0000, &[], &[])), Reading::Unreadable);
        // Random bytes, of random lengths, against random sizes too.
        for _ in 0..5_000 {
            let length = usize::try_from(random.below(400)).expect("small");
            let bytes: Vec<u8> = (0..length).map(|_| random.byte()).collect();
            agrees(&bytes);
            let _ = examine(&bytes, random.next());
        }
        // A valid header with a random table and random bytes after it.
        for _ in 0..5_000 {
            let count = usize::try_from(random.below(5)).expect("small");
            let entries: Vec<(u32, u32, u32)> = (0..count)
                .map(|_| {
                    let id = u32::try_from(random.below(12)).expect("small");
                    let offset = u32::try_from(random.below(400)).expect("small");
                    let length = u32::try_from(random.below(300)).expect("small");
                    (id, offset, length)
                })
                .collect();
            let tail = usize::try_from(random.below(500)).expect("small");
            let body: Vec<u8> = (0..tail).map(|_| random.byte()).collect();
            let version = VERSIONS[usize::try_from(random.below(2)).expect("small")];
            agrees(&file(version, &entries, &body));
        }
        // Every valid file of the tests above, with one byte changed at
        // random, many times over.
        let mut body = FINDER.to_vec();
        body.extend_from_slice(&BLANK_FORK);
        let valid = [
            file(0x0002_0000, &[(9, 50, 32), (2, 82, 286)], &body),
            file(0x0002_0000, &[(9, 50, 32), (2, 82, 0)], &FINDER),
            file(0x0001_0000, &[(9, 38, 32)], &FINDER),
        ];
        for original in &valid {
            for _ in 0..3_000 {
                let mut bytes = original.clone();
                let position = usize::try_from(random.below(bytes.len() as u64)).expect("small");
                bytes[position] = random.byte();
                agrees(&bytes);
            }
        }
    }
}
