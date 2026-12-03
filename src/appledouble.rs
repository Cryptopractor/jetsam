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
//!
//! # A file is read with certainty only if every byte of it is claimed
//!
//! Bytes that no entry claims could hold anything, and a reader that
//! ignored them could be wrong about what the file holds: Samba's
//! `vfs_fruit` writes the bytes of a resource fork into a `._NAME` before
//! it writes their length into the header (`fruit_pwrite_rsrc_adouble` of
//! `source3/modules/vfs_fruit.c`: the data at the fork's offset first, then
//! `ad_fset`), so a fork being written looks, for an instant, like a file
//! with an empty fork followed by bytes that no entry claims (finding A1 of
//! the hostile review of 0.4.0). An empty entry claims no byte: the second
//! hostile review of 0.4.0 found a fork's bytes hidden after an empty fork
//! and before an empty entry 3 placed at the end of the file, which a rule
//! that counted empty entries towards the end let pass. So a file is read
//! with certainty only if:
//!
//! - every entry, an empty one included, lies after the header and the
//!   table, and no further than the end of the file (Samba's `ad_unpack`
//!   refuses an offset past the end too);
//! - every byte after the table belongs to exactly one entry that carries
//!   bytes: those entries, in the order of their offsets, begin at the end
//!   of the table, each where the one before it ends, and the file ends
//!   where the last of them ends (no gap, no overlap, nothing after them);
//! - the resource fork (entry 2), where there is one, is the last entry: no
//!   other entry, an empty one included, ends after its offset, so that an
//!   empty fork lies exactly at the end of the file.
//!
//! Every file that macOS, Samba and Netatalk write is so: two entries, the
//! Finder information (with the attributes, on macOS) from offset 50, and
//! the resource fork right after it, to the end of the file. Of the files
//! that the reviewers of 0.4.0 gathered (those that macOS 27 wrote on FAT
//! and exFAT with `cp`, `ditto` and by setting attributes, and their crafted
//! cases), this rule and the next changed the verdict of their two attacks
//! alone.
//!
//! The one exception is the leftover of Samba's own wiping of a blank fork
//! (`ad_convert_blank_rfork` of `source3/lib/adouble.c`, at the tag
//! `samba-4.21.0`, under the option
//! `fruit:wipe_intentionally_left_blank_rfork`): it compares the 286 bytes
//! of a fork of exactly that length with the placeholder, sets the fork's
//! length to 0 and writes the header (`ad_fset`), and only then truncates
//! the file to the fork's offset (`ad_convert_truncate`, to
//! `ADEDOFF_RFORK_DOT_UND` plus the new length, 0). A truncation that
//! fails, or a server stopped between the two, leaves an entry 2 of length
//! 0 at the end of the bytes that the entries claim, the last entry,
//! followed by exactly the 286 bytes of the placeholder at the fork's
//! offset, and nothing after them. That file, and no other with bytes that
//! no entry claims, is [`Fork::Placeholder`] at the fork's offset: the
//! caller compares the 286 bytes there with [`BLANK_FORK`], every one, as
//! for a fork of that length.
//!
//! # The extended attributes in entry 9
//!
//! macOS keeps a file's extended attributes in the entry of its Finder
//! information (entry 9), after the 32 bytes of that information and 2 of
//! padding: a header of 36 bytes (the magic `ATTR`, `0x41545452`, a tag for
//! debugging, the total size, the start and the length of the area of the
//! data, 12 reserved bytes, flags and the count of attributes), then one
//! record for each attribute (the offset and the length of its data, 32
//! bits each, its flags, 16 bits, the length of its name, 8 bits, counting
//! the final NUL, and the name), each record beginning 4-byte aligned from
//! the one before. This is the layout of `attr_header_t` and `attr_entry_t`
//! in Apple's `copyfile.c` (the reader of `dot_clean` and `ditto`, which
//! restore what a `._NAME` holds) and in the kernel's `vfs_xattr.c`; Samba
//! writes it the same way (`ad_pack_xattrs`). macOS never writes the
//! resource fork among them (`copyfile_pack` gives it entry 2), but
//! `dot_clean` restores any attribute it finds there, so an attribute named
//! `com.apple.ResourceFork` would come back as the file's resource fork
//! (finding A3 of the hostile review of 0.4.0). So, where entry 9 is longer
//! than the Finder information, its list of attributes must be read with
//! certainty, and must name no resource fork (in any ASCII case of the
//! name, failing closed), or the file is [`Fork::Kept`]: an entry 9 longer
//! than 32 bytes that holds no such header, a header too short for its
//! entry, a total size or an area of data outside the entry, a record or a
//! name outside the bytes read or not before the area of data, a name
//! shorter than 2 bytes, longer than 128 (the longest that macOS allows,
//! its NUL counted) or not ended by its NUL, or an attribute's data outside
//! the area of data. An entry 9, like an entry 2, may appear once.
//!
//! **Where the list lies.** The readers do not agree on where to look for
//! it, but they agree on one layout. `copyfile.c` (`copyfile_unpack`)
//! unpacks only a file of exactly two entries whose first is entry 9, and
//! when that entry is longer than 32 bytes it reads the list at the fixed
//! offset 84 (`sizeof(apple_double_header_t)`), wherever the table says
//! that entry 9 lies; Samba (`ad_unpack_xattrs`) reads it 34 bytes after
//! the offset of entry 9; the kernel's `vfs_xattr.c` reads it only where
//! the Finder information is the first entry, at offset 50. A file whose
//! entry 9 lay elsewhere could show one reader a list that names no fork
//! and another a list that does (the second hostile review of 0.4.0 found
//! `dot_clean` restoring a 416-byte fork from such a file that jetsam had
//! judged empty). So an entry 9 longer than 32 bytes is read only in the
//! layout that every writer uses (`copyfile_pack`, Samba's `ad_init`,
//! Netatalk): **at offset 50, as the first of exactly two entries**, where
//! all three readers find the list at offset 84; anything else is
//! [`Fork::Kept`]. An entry 9 no longer than the Finder information holds
//! no list for any reader, and may lie anywhere the table allows.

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

/// The ID of the entry that holds the Finder information, and, in a file
/// that macOS writes, the list of extended attributes after it (see the
/// module docs).
const FINDER_INFO: u32 = 9;

/// The length of the Finder information at the start of entry 9; an entry 9
/// no longer than it holds no list of attributes.
const FINDER_INFO_LENGTH: u64 = 32;

/// Where an entry 9 longer than the Finder information must begin to be
/// read: offset 50, right after a table of two entries
/// (`offsetof(apple_double_header_t, finfo)` of `copyfile.c`), where every
/// writer puts it (see the module docs).
const FINDER_INFO_AT: u64 = 50;

/// The one count of entries with which an entry 9 longer than the Finder
/// information is read: two, entry 9 the first (see the module docs).
const ENTRIES_WITH_ATTRIBUTES: usize = 2;

/// Where the header of the list of attributes begins: offset 84, after the
/// 32 bytes of the Finder information at offset 50 and 2 bytes of padding
/// (`sizeof(apple_double_header_t)` of `copyfile.c`, the fixed offset at
/// which `dot_clean` reads it).
const ATTRIBUTES_AT: u64 = FINDER_INFO_AT + FINDER_INFO_LENGTH + 2;

/// The length of the header of the list of attributes: the magic, the tag
/// for debugging, the total size, the start and the length of the area of
/// the data (32 bits each), 12 reserved bytes, the flags and the count of
/// attributes (16 bits each).
const ATTRIBUTES_HEADER_LENGTH: u64 = 36;

/// The magic of the header of the list of attributes, `ATTR`.
const ATTRIBUTES_MAGIC: u32 = 0x4154_5452;

/// The length of the fixed part of the record of one attribute: the offset
/// and the length of its data (32 bits each), its flags (16 bits) and the
/// length of its name (8 bits).
const ATTRIBUTE_FIXED_LENGTH: usize = 11;

/// The longest name of an attribute, its final NUL counted: 127 bytes of
/// name (`XATTR_MAXNAMELEN` of macOS) and the NUL, as `copyfile.c` checks.
const ATTRIBUTE_NAME_LIMIT: usize = 128;

/// The name under which `dot_clean` would restore an attribute as the
/// file's resource fork (`XATTR_RESOURCEFORK_NAME` of macOS).
const RESOURCE_FORK_ATTRIBUTE: &[u8] = b"com.apple.ResourceFork";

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
    // carry bytes, which must claim every byte after the table once all are
    // read; where the entries other than the resource fork end, the
    // furthest (the end of the table, where there is none), which the fork
    // must not precede; the resource fork and the Finder information, each
    // of which may appear once.
    let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(count);
    let mut others_end = table_end;
    let mut fork: Option<(u64, u64)> = None;
    let mut finder: Option<u64> = None;
    for index in 0..count {
        let at = HEADER_LENGTH + index * ENTRY_LENGTH;
        let id = u32_at(head, at)?;
        let offset = u64::from(u32_at(head, at + 4)?);
        let length = u64::from(u32_at(head, at + 8)?);
        // ID 0 is no entry of the format.
        if id == 0 {
            return None;
        }
        // Every entry, an empty one included, lies after the header and the
        // table; its bytes may not run past the end of the file, nor end
        // beyond what 32-bit offsets can name (the sum of two 32-bit
        // numbers cannot overflow 64 bits).
        let entry_end = offset + length;
        if offset < table_end || entry_end > size || entry_end > u64::from(u32::MAX) {
            return None;
        }
        if length > 0 {
            ranges.push((offset, entry_end));
        }
        // A second resource fork, or a second Finder information, is
        // malformed: which one would count?
        let repeated = match id {
            RESOURCE_FORK => fork.replace((offset, length)).is_some(),
            FINDER_INFO => {
                // An entry 9 that holds a list of attributes is read only
                // at offset 50, as the first of exactly two entries, where
                // every reader finds the list at offset 84 (finding A3 of
                // the second hostile review of 0.4.0; see the module docs).
                if length > FINDER_INFO_LENGTH
                    && (count != ENTRIES_WITH_ATTRIBUTES || index != 0 || offset != FINDER_INFO_AT)
                {
                    return None;
                }
                finder.replace(length).is_some()
            }
            _ => false,
        };
        if repeated {
            return None;
        }
        if id != RESOURCE_FORK {
            others_end = others_end.max(entry_end);
        }
    }
    // Every byte after the table belongs to exactly one entry that carries
    // bytes: in the order of their offsets, each begins where the one
    // before ends, the first at the end of the table (no gap, no overlap;
    // finding A1, and the second hostile review of 0.4.0: an empty entry
    // claims no byte). `reach` is where the bytes so claimed end.
    ranges.sort_unstable();
    let mut reach = table_end;
    for (start, end) in ranges {
        if start != reach {
            return None;
        }
        reach = end;
    }
    // The resource fork is the last entry: no other ends after its offset.
    if fork.is_some_and(|(offset, _)| others_end > offset) {
        return None;
    }
    // The list of attributes in entry 9 must be read with certainty, and
    // must name no resource fork (finding A3).
    if let Some(length) = finder {
        attributes_hold_no_fork(head, length)?;
    }
    // The file must end where the bytes that the entries claim end, but for
    // the leftover of Samba's wiping of a blank fork: an empty entry 2 there,
    // the last entry, followed by exactly the 286 bytes that the caller
    // compares with the placeholder.
    let blank = BLANK_FORK.len() as u64;
    if size != reach {
        return match fork {
            Some((offset, 0)) if reach == offset && size == offset + blank => {
                Some(Fork::Placeholder { offset })
            }
            _ => None,
        };
    }
    Some(match fork {
        None | Some((_, 0)) => Fork::Empty,
        Some((offset, length)) if length == blank => Fork::Placeholder { offset },
        Some(_) => Fork::Kept,
    })
}

/// Whether the list of extended attributes that entry 9, `length` bytes
/// long, holds after its Finder information is read with certainty and
/// names no resource fork (see the module docs): `Some` if so, or if the
/// entry is no longer than the Finder information and holds no list;
/// `None`, and the file is kept, otherwise. An entry 9 that holds a list
/// lies at offset 50 (the caller, [`decode`], has made sure of it), so
/// the list's header is read at offset 84, where `copyfile.c` reads it. The
/// header and the records must lie within `head`, the first bytes of the
/// file; the data of the attributes need not, and are never read. Nothing
/// here can panic, whatever the bytes: every number is checked before it is
/// used as an index, and every sum of two 32-bit numbers is made in 64
/// bits.
fn attributes_hold_no_fork(head: &[u8], length: u64) -> Option<()> {
    if length <= FINDER_INFO_LENGTH {
        return Some(());
    }
    // The header lies within the entry; its numbers are read from the
    // bytes read, which hold it or the reading of them fails.
    let entry_end = FINDER_INFO_AT + length;
    let header_end = ATTRIBUTES_AT + ATTRIBUTES_HEADER_LENGTH;
    if header_end > entry_end {
        return None;
    }
    let header = usize::try_from(ATTRIBUTES_AT).ok()?;
    if u32_at(head, header)? != ATTRIBUTES_MAGIC {
        return None;
    }
    let total = u64::from(u32_at(head, header + 8)?);
    let data_start = u64::from(u32_at(head, header + 12)?);
    let data_end = data_start + u64::from(u32_at(head, header + 16)?);
    let attributes = u16_at(head, header + 34)?;
    // The list and its data end within the entry; the area of the data
    // lies after the header, and ends within the total size.
    if total > entry_end || data_start < header_end || data_end > total {
        return None;
    }
    // The records, from the end of the header, each within the bytes read
    // and before the area of the data.
    let mut at = usize::try_from(header_end).ok()?;
    for _ in 0..attributes {
        let name_at = at.checked_add(ATTRIBUTE_FIXED_LENGTH)?;
        let name_length = usize::from(*head.get(name_at - 1)?);
        let name_end = name_at.checked_add(name_length)?;
        if (name_end as u64) > data_start || !(2..=ATTRIBUTE_NAME_LIMIT).contains(&name_length) {
            return None;
        }
        let name = head.get(name_at..name_end)?;
        // The name ends with its NUL; up to the first NUL is the name that
        // a reader in C uses.
        if name.last() != Some(&0) {
            return None;
        }
        let used = name.split(|&byte| byte == 0).next()?;
        if used.eq_ignore_ascii_case(RESOURCE_FORK_ATTRIBUTE) {
            return None;
        }
        // The data of the attribute lies within the area of the data.
        let data = u64::from(u32_at(head, at)?);
        let data_length = u64::from(u32_at(head, at + 4)?);
        if data < data_start || data + data_length > data_end {
            return None;
        }
        // The next record begins 4-byte aligned from this one
        // (ATTR_ENTRY_LENGTH of copyfile.c).
        at = at.checked_add((ATTRIBUTE_FIXED_LENGTH + name_length + 3) & !3)?;
    }
    Some(())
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

    /// The bytes of entry 9 as macOS writes them at offset 50 (see
    /// `copyfile_pack` of `copyfile.c`): 32 bytes of Finder information, 2
    /// of padding, the header of the list of attributes, a record for each
    /// of `attributes` (its name, without its NUL, and its data), each
    /// 4-byte aligned, and then the data, the area of the data padded to
    /// `area` bytes where that is longer (macOS writes 3,760 bytes in all
    /// for a file with few attributes).
    fn finder_entry(attributes: &[(&[u8], &[u8])], area: usize) -> Vec<u8> {
        let mut records = Vec::new();
        for (name, _) in attributes {
            let length = name.len() + 1;
            records.push((length, (11 + length + 3) & !3));
        }
        let header_end = 50 + 34 + 36;
        let data_start = header_end + records.iter().map(|&(_, step)| step).sum::<usize>();
        let data: Vec<u8> = attributes
            .iter()
            .flat_map(|(_, data)| data.to_vec())
            .collect();
        let total = (data_start + data.len()).max(50 + area);
        let word = |value: usize| u32::try_from(value).expect("small").to_be_bytes();
        let mut entry = vec![0x11; 32];
        entry.extend_from_slice(&[0, 0]);
        entry.extend_from_slice(&ATTRIBUTES_MAGIC.to_be_bytes());
        entry.extend_from_slice(&[0; 4]);
        entry.extend_from_slice(&word(total));
        entry.extend_from_slice(&word(data_start));
        entry.extend_from_slice(&word(data.len()));
        entry.extend_from_slice(&[0; 14]);
        entry.extend_from_slice(&u16::try_from(attributes.len()).expect("few").to_be_bytes());
        let mut at = data_start;
        for ((name, value), (length, step)) in attributes.iter().zip(&records) {
            let mut record = Vec::new();
            record.extend_from_slice(&word(at));
            record.extend_from_slice(&word(value.len()));
            record.extend_from_slice(&[0, 0, u8::try_from(*length).expect("short")]);
            record.extend_from_slice(name);
            record.push(0);
            record.resize(*step, 0);
            entry.extend_from_slice(&record);
            at += value.len();
        }
        entry.extend_from_slice(&data);
        entry.resize(total - 50, 0);
        entry
    }

    /// A whole file shaped as macOS writes it: two entries, the Finder
    /// information and the attributes of [`finder_entry`] at 50, and the
    /// resource fork `fork` right after them.
    fn macos_file(attributes: &[(&[u8], &[u8])], area: usize, fork: &[u8]) -> Vec<u8> {
        let entry = finder_entry(attributes, area);
        let finder_length = u32::try_from(entry.len()).expect("small");
        let fork_length = u32::try_from(fork.len()).expect("small");
        let mut body = entry;
        body.extend_from_slice(fork);
        file(
            0x0002_0000,
            &[(9, 50, finder_length), (2, 50 + finder_length, fork_length)],
            &body,
        )
    }

    /// A file shaped as macOS writes it: entry 9 at 50, 3,760 bytes long
    /// (Finder information and extended attributes), entry 2 at 3,810; and
    /// the very bytes that macOS wrote for two files, one with a tag and an
    /// attribute of its own, one with Finder information alone (taken from
    /// the `AppleDouble` members that `tar` on macOS 27 wrote for them).
    #[test]
    fn files_shaped_as_macos_writes_them() {
        let tags: [(&[u8], &[u8]); 2] = [
            (b"com.apple.metadata:_kMDItemUserTags", b"bplist00 a tag"),
            (b"user.note", b"a note"),
        ];
        let shaped = |fork: &[u8]| macos_file(&tags, 3_760, fork);
        assert_eq!(whole(&shaped(&[])), Fork::Empty);
        let blank = shaped(&BLANK_FORK);
        assert_eq!(whole(&blank), Fork::Placeholder { offset: 3_810 });
        assert!(is_blank(&blank[3_810..]));
        assert_eq!(whole(&shaped(b"data")), Fork::Kept);
        // Written by macOS itself: entry 9 of 168 bytes holding two
        // attributes, and an empty fork at the end.
        let tagged = hex(concat!(
            "00051607000200004d6163204f53205820202020202020200002000000090000",
            "0032000000a800000002000000da000000000000000000000000000000000000",
            "00000000000000000000000000000000000000004154545200000000000000da",
            "000000c00000001a00000000000000000000000000000002000000c000000014",
            "000024636f6d2e6170706c652e6d657461646174613a5f6b4d444974656d5573",
            "6572546167730000000000d40000000600000a757365722e6e6f746500000000",
            "62706c6973743030a10155477265656e0a36080a61206e6f7465",
        ));
        assert_eq!(tagged.len(), 218);
        assert_eq!(whole(&tagged), Fork::Empty);
        let plain = hex(concat!(
            "00051607000200004d6163204f53205820202020202020200002000000090000",
            "0032000000460000000200000078000000004141414141414141414141414141",
            "4141414141414141414141414141414141410000415454520000000000000078",
            "000000780000000000000000000000000000000000000000",
        ));
        assert_eq!(plain.len(), 120);
        assert_eq!(whole(&plain), Fork::Empty);
    }

    /// The bytes that `text` writes in hexadecimal.
    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal"))
            .collect()
    }

    /// A file of `size` bytes, zeros but for the runs `runs`, each its
    /// offset and its bytes in hexadecimal: the files that real Macs wrote,
    /// which are mostly zeros, written so.
    fn sparse(size: usize, runs: &[(usize, &str)]) -> Vec<u8> {
        let mut bytes = vec![0; size];
        for &(offset, text) in runs {
            let run = hex(text);
            bytes[offset..offset + run.len()].copy_from_slice(&run);
        }
        bytes
    }

    /// The runs of the placeholder fork at 3,810, the end of the 4,096-byte
    /// `._NAME` files that macOS writes on FAT and exFAT (see [`sparse`]).
    const PLACEHOLDER_AT_3810: [(usize, &str); 5] = [
        (3_812, "0100000001"),
        (
            3_825,
            "1e54686973207265736f7572636520666f726b20696e74656e74696f6e616c6c79206c65667420626c616e6b202020",
        ),
        (4_068, "0100000001"),
        (4_081, "1e"),
        (4_091, "1c001effff"),
    ];

    /// The very bytes of `._NAME` files that macOS 27 wrote, by `cp` and by
    /// setting attributes directly, on FAT and exFAT volumes that the
    /// reviewers of 0.4.0 made (the volumes are not kept here; their files
    /// are, as runs of bytes): every one two entries, entry 9 at 50 and the
    /// fork after it to the end of the file, and judged as before by the
    /// rules of the second hostile review of 0.4.0 (an entry 9 with
    /// attributes only at 50, as the first of two; every byte claimed).
    #[test]
    fn files_that_real_macs_wrote() {
        // A Finder tag (`cp` onto exFAT): attributes, and the placeholder.
        let mut tagged = vec![
            (
                1,
                "051607000200004d6163204f53205820202020202020200002000000090000003200000eb00000000200000ee20000011e",
            ),
            (84, "415454520000000000000ee2000000a800000039"),
            (
                119,
                "01000000a800000039000024636f6d2e6170706c652e6d657461646174613a5f6b4d444974656d5573657254616773000062706c6973743030a20102555265640a3654576f726b080b1100000000000001010000000000000003",
            ),
            (224, "16"),
        ];
        tagged.extend_from_slice(&PLACEHOLDER_AT_3810);
        let tagged = sparse(4_096, &tagged);
        assert_eq!(whole(&tagged), Fork::Placeholder { offset: 3_810 });
        assert!(is_blank(&tagged[3_810..]));
        // The quarantine attribute of a download (`cp` onto FAT).
        let mut quarantined = vec![
            (
                1,
                "051607000200004d6163204f53205820202020202020200002000000090000003200000eb00000000200000ee20000011e",
            ),
            (84, "415454520000000000000ee20000009800000015"),
            (
                119,
                "010000009800000015000015636f6d2e6170706c652e71756172616e74696e6500303038333b36373439633061303b5361666172693b",
            ),
        ];
        quarantined.extend_from_slice(&PLACEHOLDER_AT_3810);
        let quarantined = sparse(4_096, &quarantined);
        assert_eq!(whole(&quarantined), Fork::Placeholder { offset: 3_810 });
        assert!(is_blank(&quarantined[3_810..]));
        // Finder information alone (exFAT), no attribute.
        let mut finder = vec![
            (
                1,
                "051607000200004d6163204f53205820202020202020200002000000090000003200000eb00000000200000ee20000011e5445585474747874",
            ),
            (84, "415454520000000000000ee200000078"),
        ];
        finder.extend_from_slice(&PLACEHOLDER_AT_3810);
        let finder = sparse(4_096, &finder);
        assert_eq!(whole(&finder), Fork::Placeholder { offset: 3_810 });
        assert!(is_blank(&finder[3_810..]));
        // A real resource fork of 1,000 bytes (FAT): kept.
        let mut forked = sparse(
            3_810,
            &[
                (
                    1,
                    "051607000200004d6163204f53205820202020202020200002000000090000003200000eb00000000200000ee2000003e8",
                ),
                (84, "415454520000000000000ee200000078"),
            ],
        );
        forked.extend(b"REAL RESOURCE FORK DATA ".iter().cycle().take(1_000));
        assert_eq!(forked.len(), 4_810);
        assert_eq!(whole(&forked), Fork::Kept);
        // Each real file with one byte more, which no entry claims, is kept.
        for real in [&tagged, &quarantined, &finder] {
            let mut longer = real.clone();
            longer.push(0);
            assert_eq!(whole(&longer), Fork::Kept);
        }
    }

    /// The reviewer's file of the second hostile review of 0.4.0, made by
    /// `craft_moved_finder.py`: two entries, entry 9 (70 bytes) at 572 and
    /// an empty fork at 642, the end of the file; at offset 84, where
    /// `copyfile.c` reads the list of attributes whatever the table says, a
    /// list naming `com.apple.ResourceFork` with the 416 bytes of a fork,
    /// which `dot_clean` restored; and in entry 9 itself, where jetsam read
    /// it, a list naming nothing. `payload` is the hidden fork.
    fn moved_finder(payload: &[u8]) -> Vec<u8> {
        let name = b"com.apple.ResourceFork\0";
        let record = (11 + name.len() + 3) & !3;
        let data_at = 120 + record;
        let finder_at = (data_at + payload.len() + 3) & !3;
        let size = finder_at + 70;
        let word = |value: usize| u32::try_from(value).expect("small").to_be_bytes();
        let mut bytes = file(
            0x0002_0000,
            &[
                (9, u32::try_from(finder_at).expect("small"), 70),
                (2, u32::try_from(size).expect("small"), 0),
            ],
            &[],
        );
        bytes.resize(size, 0);
        // The list that dot_clean reads, at 84: one attribute, the fork.
        let mut list = b"ATTR".to_vec();
        list.extend_from_slice(&[0; 4]);
        list.extend_from_slice(&word(size));
        list.extend_from_slice(&word(data_at));
        list.extend_from_slice(&word(payload.len()));
        list.extend_from_slice(&[0; 14]);
        list.extend_from_slice(&1_u16.to_be_bytes());
        list.extend_from_slice(&word(data_at));
        list.extend_from_slice(&word(payload.len()));
        list.extend_from_slice(&[0, 0, u8::try_from(name.len()).expect("short")]);
        list.extend_from_slice(name);
        bytes[84..84 + list.len()].copy_from_slice(&list);
        bytes[data_at..data_at + payload.len()].copy_from_slice(payload);
        // The list that jetsam read, in entry 9 itself: none.
        let mut benign = b"ATTR".to_vec();
        benign.extend_from_slice(&[0; 4]);
        benign.extend_from_slice(&word(size));
        benign.extend_from_slice(&word(size));
        benign.extend_from_slice(&[0; 20]);
        let at = finder_at + 34;
        bytes[at..at + benign.len()].copy_from_slice(&benign);
        bytes
    }

    /// An entry 9 longer than the Finder information, which holds a list
    /// of attributes, is read only at offset 50, as the first of exactly
    /// two entries, where every reader finds the list (finding A3 of the
    /// second hostile review of 0.4.0: `dot_clean` read the list at offset
    /// 84 whatever the table said, and restored a fork from a file that
    /// jetsam judged empty). Anything else is kept; an entry 9 of 32 bytes,
    /// which holds no list for any reader, may lie anywhere.
    #[test]
    fn attributes_are_read_only_where_every_reader_finds_them() {
        // The reviewer's reproduction: 642 bytes, judged empty before.
        let payload: Vec<u8> = b"MY PRECIOUS RESOURCE FORK ".repeat(16);
        let moved = moved_finder(&payload);
        assert_eq!(moved.len(), 642);
        assert_eq!(
            &moved[26..50],
            &hex("000000090000023c00000046000000020000028200000000")
        );
        assert_eq!(whole(&moved), Fork::Kept);
        // Its benign list where the table puts entry 9 would read as none.
        assert_eq!(&moved[572 + 34..572 + 38], b"ATTR");
        // The same list of attributes, naming another attribute alone, is
        // read at 50 as the first of two entries; anywhere else it is kept.
        let tag: [(&[u8], &[u8]); 1] = [(b"user.tag", b"hello")];
        let entry = finder_entry(&tag, 0);
        let length = u32::try_from(entry.len()).expect("small");
        let at_50 = file(0x0002_0000, &[(9, 50, length), (2, 50 + length, 0)], &entry);
        assert_eq!(whole(&at_50), Fork::Empty);
        // Version 1 alike: the layout decides, not the version.
        let version_1 = file(0x0001_0000, &[(9, 50, length), (2, 50 + length, 0)], &entry);
        assert_eq!(whole(&version_1), Fork::Empty);
        // Entry 9 second of two, at 50 by an empty first entry.
        let second = file(0x0002_0000, &[(3, 50, 0), (9, 50, length)], &entry);
        assert_eq!(whole(&second), Fork::Kept);
        // One entry alone, at 38: the table is shorter.
        let alone = file(0x0002_0000, &[(9, 38, length)], &entry);
        assert_eq!(whole(&alone), Fork::Kept);
        // Three entries, the third empty: the table is longer, and the
        // list no longer at 84.
        let three = file(
            0x0002_0000,
            &[(9, 62, length), (3, 62 + length, 0), (2, 62 + length, 0)],
            &entry,
        );
        assert_eq!(whole(&three), Fork::Kept);
        // Two entries, entry 9 first but after a gap of two bytes.
        let mut shifted = vec![0, 0];
        shifted.extend_from_slice(&entry);
        let gapped = file(
            0x0002_0000,
            &[(9, 52, length), (2, 52 + length, 0)],
            &shifted,
        );
        assert_eq!(whole(&gapped), Fork::Kept);
        // Two entries, entry 9 first at 54, after a fork of 4 bytes: the
        // fork is not the last entry, and the list not at 84 either.
        let mut after = b"fork".to_vec();
        after.extend_from_slice(&entry);
        let late = file(0x0002_0000, &[(9, 54, length), (2, 50, 4)], &after);
        assert_eq!(whole(&late), Fork::Kept);
        // An entry 9 of 32 bytes holds no list, and is read where it lies:
        // second of two, after an entry 3 of 4 bytes.
        let mut finder_second = b"name".to_vec();
        finder_second.extend_from_slice(&FINDER);
        let plain = file(0x0002_0000, &[(3, 50, 4), (9, 54, 32)], &finder_second);
        assert_eq!(whole(&plain), Fork::Empty);
    }

    /// The reviewer's file of the second hostile review of 0.4.0 for
    /// finding A1, made by `make_e2e.py`: entry 9 at 62, an empty fork at
    /// 94, the 312 bytes of a fork from 94 to 406 that no entry claims, and
    /// an empty entry 3 at 406, the end of the file, which the rule of the
    /// first review counted as the end of the entries.
    fn hidden_after_an_empty_fork(fork: &[u8]) -> Vec<u8> {
        let end = 94 + u32::try_from(fork.len()).expect("small");
        // The reviewer's Finder information: 32 zeros.
        let mut body = vec![0; 32];
        body.extend_from_slice(fork);
        file(0x0002_0000, &[(9, 62, 32), (2, 94, 0), (3, end, 0)], &body)
    }

    /// Every byte after the table must belong to exactly one entry that
    /// carries bytes, and the resource fork must be the last entry (the
    /// second hostile review of 0.4.0: an empty entry claims no byte). The
    /// reviewer's file is kept; so is any gap, at the start, between two
    /// entries or at the end, and a fork followed by another entry. An
    /// empty entry before the fork changes nothing.
    #[test]
    fn every_byte_is_claimed() {
        let fork: Vec<u8> = b"MY PRECIOUS RESOURCE FORK ".repeat(12);
        let hidden = hidden_after_an_empty_fork(&fork);
        assert_eq!(hidden.len(), 406);
        assert_eq!(whole(&hidden), Fork::Kept);
        // The same with exactly 286 bytes hidden: no leftover of Samba's,
        // since the fork is not the last entry.
        assert_eq!(whole(&hidden_after_an_empty_fork(&BLANK_FORK)), Fork::Kept);
        // Without the empty entry 3, those 286 bytes are Samba's leftover.
        let mut leftover = file(0x0002_0000, &[(9, 50, 32), (2, 82, 0)], &FINDER);
        leftover.extend_from_slice(&BLANK_FORK);
        assert_eq!(whole(&leftover), Fork::Placeholder { offset: 82 });
        // A gap between the table and the first entry.
        let mut late_body = vec![0; 4];
        late_body.extend_from_slice(&FINDER);
        let late = file(0x0002_0000, &[(9, 54, 32), (2, 86, 0)], &late_body);
        assert_eq!(whole(&late), Fork::Kept);
        // A gap between two entries.
        let mut gapped = FINDER.to_vec();
        gapped.extend_from_slice(&[0; 4]);
        gapped.extend_from_slice(b"fork");
        let between = file(0x0002_0000, &[(9, 50, 32), (2, 86, 4)], &gapped);
        assert_eq!(whole(&between), Fork::Kept);
        // A fork followed by another entry that carries bytes.
        let mut followed = FINDER.to_vec();
        followed.extend_from_slice(b"name");
        let not_last = file(
            0x0002_0000,
            &[(9, 62, 32), (2, 94, 0), (3, 94, 4)],
            &followed,
        );
        assert_eq!(whole(&not_last), Fork::Kept);
        // Entries in any order of the table, contiguous, the fork last.
        let mut ordered = b"name".to_vec();
        ordered.extend_from_slice(&FINDER);
        let shuffled = file(
            0x0002_0000,
            &[(2, 98, 0), (9, 66, 32), (3, 62, 4)],
            &ordered,
        );
        assert_eq!(whole(&shuffled), Fork::Empty);
        // An empty entry other than the fork, before the fork's offset.
        let empty_before = file(0x0002_0000, &[(9, 62, 32), (3, 70, 0), (2, 94, 0)], &FINDER);
        assert_eq!(whole(&empty_before), Fork::Empty);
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
        let mut overflowing = file(0x0002_0000, &[(3, 0xFFFF_FFF0, 0x20)], &[]);
        assert_eq!(whole(&overflowing), Fork::Kept);
        overflowing.resize(HEAD_LIMIT, 0);
        let huge = u64::from(u32::MAX) + 0x100;
        assert_eq!(examine(&overflowing, huge), Fork::Kept);
        // An entry that ends just below the limit of 32 bits, from the end
        // of the table: read, with nothing overflowing.
        let mut fitting = file(0x0002_0000, &[(3, 38, 0xFFFF_FFF0 - 38)], &[]);
        fitting.resize(HEAD_LIMIT, 0);
        assert_eq!(examine(&fitting, 0xFFFF_FFF0), Fork::Empty);
        // Bytes that no entry claims before such an entry keep the file.
        let mut gapped = file(0x0002_0000, &[(3, 0xFFFF_FFD0, 0x20)], &[]);
        gapped.resize(HEAD_LIMIT, 0);
        assert_eq!(examine(&gapped, 0xFFFF_FFF0), Fork::Kept);
        // Two Finder informations, whatever their lengths.
        let twice = file(0x0002_0000, &[(9, 50, 0), (9, 50, 0)], &[]);
        assert_eq!(whole(&twice), Fork::Kept);
        // An empty entry before the end of the table, or after the end of
        // the file.
        let early = file(0x0002_0000, &[(9, 50, 32), (2, 0, 0)], &FINDER);
        assert_eq!(whole(&early), Fork::Kept);
        let late = file(0x0002_0000, &[(9, 50, 32), (2, 83, 0)], &FINDER);
        assert_eq!(whole(&late), Fork::Kept);
        // Two resource forks, whatever their lengths.
        let twice = file(0x0002_0000, &[(2, 50, 0), (2, 50, 0)], &[0; 24]);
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
        // beyond it, within the file, which ends where they end (an entry 3
        // claims the bytes between the Finder information and the fork).
        let size = HEAD_LIMIT as u64 + 10;
        let offset = u32::try_from(size - 286).expect("small");
        let mut long = file(
            0x0002_0000,
            &[(9, 62, 32), (3, 94, offset - 94), (2, offset, 286)],
            &FINDER,
        );
        long.resize(HEAD_LIMIT, 0);
        assert_eq!(
            examine(&long, size),
            Fork::Placeholder {
                offset: u64::from(offset)
            }
        );
        assert_eq!(examine(&long[..HEAD_LIMIT - 1], size), Fork::Kept);
        let far = file(0x0002_0000, &[(3, 50, 69_950), (2, 70_000, 286)], &[]);
        let mut far_head = far.clone();
        far_head.resize(HEAD_LIMIT, 0);
        assert_eq!(
            examine(&far_head, 70_286),
            Fork::Placeholder { offset: 70_000 }
        );
        assert_eq!(examine(&far_head, 70_285), Fork::Kept);
    }

    /// A file is read with certainty only if it ends where the bytes that
    /// its entries claim end (finding A1 of the hostile review of 0.4.0):
    /// bytes after them, whatever they are, keep it, as a fork that Samba
    /// writes before its length is; but for the leftover of Samba's wiping of
    /// a blank fork, an empty entry 2 at the end of the entries followed by
    /// exactly 286 bytes, which the caller compares with the placeholder.
    #[test]
    fn files_end_where_their_entries_end() {
        let empty = file(0x0002_0000, &[(9, 50, 32), (2, 82, 0)], &FINDER);
        assert_eq!(whole(&empty), Fork::Empty);
        // A fork being written: its bytes, and not yet its length.
        for trailing in [&b"x"[..], b"MY PRECIOUS RESOURCE FORK", &[0; 4_000]] {
            let mut writing = empty.clone();
            writing.extend_from_slice(trailing);
            assert_eq!(whole(&writing), Fork::Kept, "{}", trailing.len());
        }
        // A file of Finder information alone, with a byte more.
        let mut finder = file(0x0002_0000, &[(9, 38, 32)], &FINDER);
        assert_eq!(whole(&finder), Fork::Empty);
        finder.push(0);
        assert_eq!(whole(&finder), Fork::Kept);
        // A table of no entry: the file ends where the table ends.
        let none = file(0x0002_0000, &[], &[]);
        assert_eq!(whole(&none), Fork::Empty);
        assert_eq!(whole(&[none.as_slice(), &[0]].concat()), Fork::Kept);
        // Samba's leftover: the placeholder after an empty fork, read back
        // at the fork's offset by the caller.
        let mut leftover = empty.clone();
        leftover.extend_from_slice(&BLANK_FORK);
        assert_eq!(whole(&leftover), Fork::Placeholder { offset: 82 });
        assert!(is_blank(&leftover[82..]));
        // One byte more or less is no leftover; nor is an empty fork that
        // is not the last entry.
        let mut longer = leftover.clone();
        longer.push(0);
        assert_eq!(whole(&longer), Fork::Kept);
        assert_eq!(whole(&leftover[..leftover.len() - 1]), Fork::Kept);
        let mut not_last = file(0x0002_0000, &[(2, 50, 0), (9, 50, 32)], &FINDER);
        not_last.extend_from_slice(&BLANK_FORK);
        assert_eq!(whole(&not_last), Fork::Kept);
        // Another 286 bytes after the empty fork: a placeholder by its
        // place and length, never blank by its content.
        let mut lookalike = empty;
        lookalike.extend_from_slice(&[0x42; 286]);
        assert_eq!(whole(&lookalike), Fork::Placeholder { offset: 82 });
        assert!(!is_blank(&lookalike[82..]));
    }

    /// The list of attributes in entry 9 is read with certainty and must
    /// name no resource fork (finding A3 of the hostile review of 0.4.0):
    /// `dot_clean` would restore an attribute named `com.apple.ResourceFork`
    /// as the file's fork. Every way the list cannot be read keeps the file.
    #[test]
    fn attributes_that_name_a_fork_are_kept() {
        // The reviewer's file: an attribute named so, and an empty fork.
        let hidden: [(&[u8], &[u8]); 1] = [(RESOURCE_FORK_ATTRIBUTE, b"HIDDEN RESOURCE FORK")];
        assert_eq!(whole(&macos_file(&hidden, 0, &[])), Fork::Kept);
        assert_eq!(whole(&macos_file(&hidden, 0, &BLANK_FORK)), Fork::Kept);
        // In any ASCII case, and as the second attribute.
        let spelt: [(&[u8], &[u8]); 2] = [
            (b"user.tag", b"hello"),
            (b"COM.APPLE.resourcefork", b"fork"),
        ];
        assert_eq!(whole(&macos_file(&spelt, 0, &[])), Fork::Kept);
        // A name that a reader in C would cut at its first NUL.
        let cut: [(&[u8], &[u8]); 1] = [(b"com.apple.ResourceFork\0x", b"fork")];
        assert_eq!(whole(&macos_file(&cut, 0, &[])), Fork::Kept);
        // Another attribute alone, or none, is no fork.
        let tag: [(&[u8], &[u8]); 1] = [(b"user.tag", b"hello")];
        assert_eq!(whole(&macos_file(&tag, 0, &[])), Fork::Empty);
        assert_eq!(whole(&macos_file(&[], 0, &[])), Fork::Empty);
    }

    /// Every way in which the list of attributes in entry 9 cannot be read
    /// with certainty keeps the file.
    #[test]
    fn unreadable_attributes_are_kept() {
        let tag: [(&[u8], &[u8]); 1] = [(b"user.tag", b"hello")];
        let good = macos_file(&tag, 0, &[]);
        assert_eq!(whole(&good), Fork::Empty);
        // Offsets in the file: the header at 84 (magic 84, total size 92,
        // start of the data 96, its length 100, count 118), the record at
        // 120 (data 120, its length 124, the length of the name 130, the
        // name from 131).
        let with = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut bytes = good.clone();
            change(&mut bytes);
            whole(&bytes)
        };
        let set = |bytes: &mut Vec<u8>, at: usize, value: u32| {
            bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
        };
        // No magic.
        assert_eq!(with(&|bytes| bytes[84] = b'X'), Fork::Kept);
        // A total size beyond the entry, a start of the data inside the
        // header, an area of data beyond the total size.
        assert_eq!(with(&|bytes| set(bytes, 92, 1_000)), Fork::Kept);
        assert_eq!(with(&|bytes| set(bytes, 96, 100)), Fork::Kept);
        assert_eq!(with(&|bytes| set(bytes, 100, 1_000)), Fork::Kept);
        // More records than the bytes before the data hold.
        assert_eq!(with(&|bytes| bytes[119] = 2), Fork::Kept);
        assert_eq!(with(&|bytes| bytes[118] = 0xFF), Fork::Kept);
        // Names too short, too long, or without their NUL.
        assert_eq!(with(&|bytes| bytes[130] = 1), Fork::Kept);
        assert_eq!(with(&|bytes| bytes[130] = 200), Fork::Kept);
        assert_eq!(with(&|bytes| bytes[139] = b'x'), Fork::Kept);
        // Data before the area of the data, or past its end.
        assert_eq!(with(&|bytes| set(bytes, 120, 100)), Fork::Kept);
        assert_eq!(with(&|bytes| set(bytes, 124, 6)), Fork::Kept);
        // An entry 9 longer than the Finder information, too short for a
        // header, or holding something else.
        let short = file(0x0002_0000, &[(9, 50, 60), (2, 110, 0)], &[0; 60]);
        assert_eq!(whole(&short), Fork::Kept);
        let other = file(0x0002_0000, &[(9, 50, 100), (2, 150, 0)], &[0; 100]);
        assert_eq!(whole(&other), Fork::Kept);
        // A list whose records run past the bytes read: as many records of
        // `user.x` (20 bytes each, from 120) as the head holds read, one
        // more not, its name beyond the head.
        let records = |count: u16| {
            let mut far = file(0x0002_0000, &[(9, 50, 70_000), (2, 70_050, 0)], &[]);
            far.resize(HEAD_LIMIT, 0);
            let mut header = b"ATTR".to_vec();
            header.extend_from_slice(&[0; 4]);
            header.extend_from_slice(&70_050_u32.to_be_bytes());
            header.extend_from_slice(&70_050_u32.to_be_bytes());
            header.extend_from_slice(&[0; 18]);
            header.extend_from_slice(&count.to_be_bytes());
            far[84..120].copy_from_slice(&header);
            for at in (120..HEAD_LIMIT).step_by(20) {
                let mut record = 70_050_u32.to_be_bytes().to_vec();
                record.extend_from_slice(&[0, 0, 0, 0, 0, 0, 7]);
                record.extend_from_slice(b"user.x\0");
                record.resize(20, 0);
                let end = (at + 20).min(HEAD_LIMIT);
                far[at..end].copy_from_slice(&record[..end - at]);
            }
            examine(&far, 70_050)
        };
        assert_eq!(records(3_270), Fork::Empty);
        assert_eq!(records(3_271), Fork::Kept);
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

    /// An independent, simple reading of the layout of a file of `bytes`,
    /// for a file that `examine` did not keep: where the bytes that its
    /// entries claim end, if every byte from the end of its table to there
    /// belongs to exactly one entry that carries bytes (checked byte by
    /// byte), no entry but the resource fork ends after the fork's offset,
    /// and an entry 9 longer than 32 bytes is the first of two at offset
    /// 50; `None` otherwise.
    fn claimed_end(bytes: &[u8]) -> Option<usize> {
        let word = |at: usize| -> usize {
            usize::try_from(u32::from_be_bytes(
                bytes[at..at + 4].try_into().expect("four bytes"),
            ))
            .expect("small")
        };
        let count = usize::from(u16::from_be_bytes([bytes[24], bytes[25]]));
        let table_end = 26 + 12 * count;
        let entries: Vec<(usize, usize, usize)> = (0..count)
            .map(|index| {
                let at = 26 + 12 * index;
                (word(at), word(at + 4), word(at + 8))
            })
            .collect();
        let end = entries
            .iter()
            .map(|&(_, offset, length)| offset + length)
            .chain([table_end])
            .max()?;
        let mut owners = vec![0_u8; end];
        for &(_, offset, length) in &entries {
            for owner in &mut owners[offset..offset + length] {
                *owner += 1;
            }
        }
        let claimed = table_end
            + owners[table_end..]
                .iter()
                .take_while(|&&owners| owners == 1)
                .count();
        let fork_last = entries.iter().filter(|entry| entry.0 == 2).all(|fork| {
            entries
                .iter()
                .filter(|other| other.0 != 2)
                .all(|other| other.1 + other.2 <= fork.1)
        });
        let finder_placed = entries.iter().enumerate().all(|(index, entry)| {
            entry.0 != 9 || entry.2 <= 32 || (count == 2 && index == 0 && entry.1 == 50)
        });
        (owners[claimed..].iter().all(|&owners| owners == 0) && fork_last && finder_placed)
            .then_some(claimed)
    }

    /// Checks a verdict on a whole file of `bytes` against the independent
    /// readings: empty only with no entry 2 or one of length 0, a
    /// placeholder only with an entry 2 of 286 bytes at its offset, within
    /// the file; and either only for a file whose every byte its entries
    /// claim, but for the 286 bytes of Samba's leftover (see
    /// [`claimed_end`]).
    fn agrees(bytes: &[u8]) {
        let length = bytes.len();
        match whole(bytes) {
            Fork::Kept => {}
            Fork::Empty => {
                let fork = fork_of(bytes);
                assert!(
                    matches!(fork, Reading::NoFork | Reading::Fork(_, 0)),
                    "{fork:?}"
                );
                assert_eq!(claimed_end(bytes), Some(length));
            }
            Fork::Placeholder { offset } => {
                let fork = fork_of(bytes);
                let leftover = fork == Reading::Fork(offset, 0) && offset + 286 == length as u64;
                assert!(fork == Reading::Fork(offset, 286) || leftover, "{fork:?}");
                assert!(offset + 286 <= length as u64);
                let claimed = if leftover { length - 286 } else { length };
                assert_eq!(claimed_end(bytes), Some(claimed));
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
        // Tables that claim every byte, in a random order of the table, of
        // random IDs (2, 3 and 9 among them) and lengths (none, 32 and the
        // placeholder's among them), some with one offset or length moved by
        // a few bytes, or a few bytes more at the end: many are read, and
        // every verdict agrees with the independent readings.
        let mut read = 0;
        for _ in 0..20_000 {
            let count = 1 + usize::try_from(random.below(4)).expect("small");
            let lengths = [0, 1, 4, 32, 286, 300];
            let mut at = u32::try_from(26 + 12 * count).expect("small");
            let mut entries: Vec<(u32, u32, u32)> = (0..count)
                .map(|_| {
                    let id = [2, 3, 9, 11][usize::try_from(random.below(4)).expect("small")];
                    let length = lengths[usize::try_from(random.below(6)).expect("small")];
                    let entry = (id, at, length);
                    at += length;
                    entry
                })
                .collect();
            let mut size = usize::try_from(at).expect("small");
            match random.below(4) {
                0 => {
                    let index = usize::try_from(random.below(count as u64)).expect("small");
                    let moved = u32::try_from(random.below(5)).expect("small");
                    entries[index].1 = entries[index].1.saturating_add(moved).saturating_sub(2);
                }
                1 => size += usize::try_from(random.below(3)).expect("small"),
                _ => {}
            }
            for index in (1..count).rev() {
                let other = usize::try_from(random.below(index as u64 + 1)).expect("small");
                entries.swap(index, other);
            }
            let mut bytes = file(0x0002_0000, &entries, &[]);
            bytes.resize(size, 0x42);
            if whole(&bytes) != Fork::Kept {
                read += 1;
            }
            agrees(&bytes);
        }
        assert!(read > 2_000, "{read}");
        // Samba's leftover agrees with the independent reading too: an
        // empty fork, and the 286 bytes after it at the end of the file.
        let mut leftover = file(0x0002_0000, &[(9, 50, 32), (2, 82, 0)], &FINDER);
        leftover.extend_from_slice(&BLANK_FORK);
        agrees(&leftover);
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
