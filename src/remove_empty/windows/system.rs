/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The calls into the Windows system that the Windows backend of the removal
 * makes itself: the one module of jetsam that may use unsafe code. Each
 * system call is wrapped once, in a safe function, in a block that makes
 * that one call and proves its preconditions.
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

//! The calls into the Windows system that the backend makes itself.
//!
//! # Why this module exists
//!
//! The standard library cannot open a name relative to a directory handle
//! on Windows, nor list a directory through its handle, nor delete an
//! object through the handle that examined it. Each of these is what keeps
//! a removal inside its tree (see the documentation of `super`), and each
//! needs a system call that no safe crate offers as the removal needs it
//! (cap-std, used before, lists a directory by a path rebuilt from its
//! handle, which Win32 then normalises, and deletes through a second open).
//! So the backend calls the system itself, through the bindings of
//! `windows-sys`, here and nowhere else: jetsam denies unsafe code in every
//! other module (`unsafe_code = "deny"` in `Cargo.toml`), and Clippy denies
//! any unsafe block without a `SAFETY` comment or with more than one unsafe
//! operation.
//!
//! # How it is kept small and auditable
//!
//! - Every function makes **one** system call, in one unsafe block, whose
//!   `SAFETY` comment proves the call's preconditions from the function's
//!   own code: which pointers are passed, what they point to, how long it
//!   lives, how much the system may write, and that the handle stays open.
//! - Handles are borrowed (`BorrowedHandle`), so they are open for the
//!   whole call, and every handle the system creates is wrapped at once in
//!   an `OwnedHandle`, which closes it on every path, a panic included.
//! - Buffers are owned by Rust (`Vec<u64>`, aligned to 8 bytes, which is
//!   more than any structure asked for needs) and are turned into bytes in
//!   safe code; the structures are read from those bytes by the pure
//!   functions of `windows_info`, never through pointers.
//! - Nothing here decides anything: a failure is returned as the system
//!   reported it ([`Failure`]), and every decision on it is taken, and
//!   tested on every platform, in `windows_info`.
//! - The constants passed to the system are those of `windows_info`
//!   (written out, so that the pure module compiles everywhere); the
//!   assertions at the end of this file prove at compile time that each
//!   equals the binding's own value.
//!
//! # The calls
//!
//! | Function             | System call                        | Why |
//! |----------------------|------------------------------------|-----|
//! | [`open_relative`]    | `NtOpenFile`                       | opens one name relative to a directory handle (`RootDirectory`), exactly as listed, never following a reparse point, with the access, sharing and options asked for; keeps the `NTSTATUS` |
//! | (inside it)          | `OwnedHandle::from_raw_handle`     | takes ownership of the handle the open created |
//! | [`failure`]          | `RtlNtStatusToDosError`            | the Windows error code of an `NTSTATUS`, which the standard library turns into an error kind |
//! | [`query`]            | `GetFileInformationByHandleEx`     | attributes and reparse tag, identity, streams, pending deletion, and the listing through the handle |
//! | [`query_classic`]    | `GetFileInformationByHandle`       | the identity where `FileIdInfo` is unknown, and the 64-bit file index that a listing's identifier is compared with |
//! | [`file_type`]        | `GetFileType`                      | tells a file on a disk from a device or a pipe |
//! | [`set_information`]  | `NtSetInformationFile`             | the disposition (deletion) through the handle that examined the object; keeps the `NTSTATUS` |
//! | [`query_volume`]     | `NtQueryVolumeInformationFile`     | the characteristics of the volume's device, which tell a network share |
//! | [`final_path`]       | `GetFinalPathNameByHandleW`        | the path of the open parent of the target, read back from its handle |

#![allow(
    unsafe_code,
    reason = "the one module of jetsam that calls the Windows system directly; every block makes one call and proves its preconditions"
)]

use std::io;
use std::os::windows::io::{AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle};
use std::ptr;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    NtOpenFile, NtQueryVolumeInformationFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS, RtlNtStatusToDosError, UNICODE_STRING};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_NAME_NORMALIZED, GetFileInformationByHandle,
    GetFileInformationByHandleEx, GetFileType, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::core::BOOL;

use super::super::windows_info::{self as info, Failure, SingleName};

/// The size of an `OBJECT_ATTRIBUTES`, as its `Length` field states it.
#[allow(
    clippy::cast_possible_truncation,
    reason = "the structure is 48 bytes at most; the assertion below proves it fits"
)]
const OBJECT_ATTRIBUTES_SIZE: u32 = size_of::<OBJECT_ATTRIBUTES>() as u32;
const _: () = assert!(size_of::<OBJECT_ATTRIBUTES>() <= u32::MAX as usize);

/// The size of the value that [`set_information`] passes.
#[allow(
    clippy::cast_possible_truncation,
    reason = "four bytes, which fit any integer type"
)]
const VALUE_SIZE: u32 = size_of::<u32>() as u32;

/// The number of 64-bit words that hold a `BY_HANDLE_FILE_INFORMATION`.
const BY_HANDLE_WORDS: usize = info::BY_HANDLE_SIZE.div_ceil(8);
// The buffer of query_classic holds the structure, and is aligned at least
// as strictly as it is.
const _: () = assert!(BY_HANDLE_WORDS * 8 >= size_of::<BY_HANDLE_FILE_INFORMATION>());
const _: () = assert!(align_of::<u64>() >= align_of::<BY_HANDLE_FILE_INFORMATION>());
const _: () = assert!(size_of::<BY_HANDLE_FILE_INFORMATION>() == info::BY_HANDLE_SIZE);

/// The failure of a native call that returned `status`, with the Windows
/// error code the system gives it.
fn failure(status: NTSTATUS) -> Failure {
    // SAFETY: RtlNtStatusToDosError takes its argument by value and reads
    // no memory of the caller; any NTSTATUS is a valid argument (one without
    // a Windows equivalent gives ERROR_MR_MID_NOT_FOUND).
    let code = unsafe { RtlNtStatusToDosError(status) };
    Failure::native(status, code)
}

/// Succeeds if a native call returned a success or an information status
/// (`NT_SUCCESS`: not negative), and fails with its failure otherwise.
fn succeeded(status: NTSTATUS) -> Result<(), Failure> {
    if status < 0 {
        Err(failure(status))
    } else {
        Ok(())
    }
}

/// Succeeds if a Win32 call returned true (any value but 0), and fails with
/// the thread's last error otherwise, read at once, before any other call
/// can change it.
fn returned_true(result: BOOL) -> Result<(), Failure> {
    if result == 0 {
        let code = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        Err(Failure::win32(code.cast_unsigned()))
    } else {
        Ok(())
    }
}

/// The first `size` bytes of `words`, in the order the system wrote them
/// (every Windows architecture is little-endian, so these are the bytes of
/// the structure in memory).
fn bytes(words: &[u64], size: usize) -> Vec<u8> {
    words
        .iter()
        .flat_map(|word| word.to_ne_bytes())
        .take(size)
        .collect()
}

/// The capacity, in bytes, of `words` as a system call's buffer length
/// (never more than the buffer holds).
fn capacity(words: &[u64]) -> u32 {
    u32::try_from(size_of_val(words)).unwrap_or(u32::MAX)
}

/// Opens `name` (one name, checked by `windows_info::single_name`, which
/// alone makes a [`SingleName`]) relative to the directory `root`, with
/// `access`, the sharing `share` and the open options `options`; the name
/// is matched without regard to case, as `CreateFileW` matches it.
pub(super) fn open_relative(
    root: BorrowedHandle<'_>,
    name: SingleName<'_>,
    access: u32,
    share: u32,
    options: u32,
) -> Result<OwnedHandle, Failure> {
    // The length is counted in bytes in a 16-bit field: SingleName holds
    // the exact size of the name, computed once by single_name from a name
    // short enough for the count to hold whole (a compile-time assertion in
    // windows_info proves it), so the name passed is never shortened.
    let units = name.units();
    let object_name = UNICODE_STRING {
        Length: name.bytes(),
        MaximumLength: name.bytes(),
        // NtOpenFile never writes through the name; the pointer is mutable
        // only because the structure's field is.
        Buffer: units.as_ptr().cast_mut(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: OBJECT_ATTRIBUTES_SIZE,
        RootDirectory: root.as_raw_handle(),
        ObjectName: &raw const object_name,
        Attributes: info::OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let mut status_block = IO_STATUS_BLOCK::default();
    let mut opened: HANDLE = ptr::null_mut();
    // SAFETY: every pointer passed is to a local of this frame, alive until
    // the call returns: `opened` and `status_block`, which the call writes
    // (one handle, one IO_STATUS_BLOCK), and `attributes`, which it reads,
    // as it reads `object_name` through it and the `name.bytes()` bytes of
    // `units` through that (a borrowed slice of exactly that many bytes,
    // since SingleName's size is the slice's own, computed by single_name).
    // `root` is a borrowed handle, so it stays open for the call. The call
    // is synchronous: nothing is written after it returns.
    let status = unsafe {
        NtOpenFile(
            &raw mut opened,
            access,
            &raw const attributes,
            &raw mut status_block,
            share,
            options,
        )
    };
    succeeded(status)?;
    // SAFETY: NtOpenFile succeeded, so `opened` is a new handle that this
    // process owns, that nothing else refers to and that nothing else will
    // close: the OwnedHandle takes it over and closes it when dropped.
    Ok(unsafe { OwnedHandle::from_raw_handle(opened) })
}

/// The first `size` bytes of the information class `class` of the object
/// that `handle` holds, from `GetFileInformationByHandleEx`.
pub(super) fn query(
    handle: BorrowedHandle<'_>,
    class: i32,
    size: usize,
) -> Result<Vec<u8>, Failure> {
    let mut words = vec![0_u64; size.div_ceil(8)];
    let length = capacity(&words);
    // SAFETY: `words` is a live, writable buffer of at least `length` bytes,
    // aligned to 8 bytes (as strictly as any information class asks),
    // owned by this frame and referred to by nothing else during the call,
    // which writes no more than `length` bytes into it and nothing after it
    // returns. `handle` is borrowed, so it stays open for the call.
    let result = unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw_handle(),
            class,
            words.as_mut_ptr().cast(),
            length,
        )
    };
    returned_true(result)?;
    Ok(bytes(&words, size))
}

/// The bytes of the `BY_HANDLE_FILE_INFORMATION` of the object that
/// `handle` holds, from `GetFileInformationByHandle`.
pub(super) fn query_classic(handle: BorrowedHandle<'_>) -> Result<Vec<u8>, Failure> {
    let mut words = [0_u64; BY_HANDLE_WORDS];
    // SAFETY: `words` is a live, writable local of this frame, large enough
    // and aligned at least as strictly as a BY_HANDLE_FILE_INFORMATION (both
    // proven by the assertions above), which is all the call writes, before
    // it returns. `handle` is borrowed, so it stays open for the call.
    let result =
        unsafe { GetFileInformationByHandle(handle.as_raw_handle(), words.as_mut_ptr().cast()) };
    returned_true(result)?;
    Ok(bytes(&words, info::BY_HANDLE_SIZE))
}

/// The type of the object that `handle` holds (`FILE_TYPE_DISK` for a file
/// or a directory; 0 when the system cannot tell).
pub(super) fn file_type(handle: BorrowedHandle<'_>) -> u32 {
    // SAFETY: GetFileType reads nothing but the handle, which is borrowed,
    // so it stays open for the call.
    unsafe { GetFileType(handle.as_raw_handle()) }
}

/// Sets the information class `class` of the object that `handle` holds to
/// the 32-bit value `value` (the flags of a `FILE_DISPOSITION_INFORMATION_EX`,
/// or, in its first byte, the `BOOLEAN` of a `FILE_DISPOSITION_INFORMATION`),
/// through `NtSetInformationFile`, which keeps the `NTSTATUS`.
pub(super) fn set_information(
    handle: BorrowedHandle<'_>,
    class: i32,
    value: u32,
) -> Result<(), Failure> {
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the call reads VALUE_SIZE (4) bytes from `value`, a local of
    // this frame aligned to 4 bytes (as both disposition classes require),
    // and writes only `status_block`, another local; it is synchronous for
    // the caller whatever the handle (the system waits on its own event for
    // a handle opened without synchronous I/O), so nothing is written after
    // it returns. `handle` is borrowed, so it stays open for the call.
    let status = unsafe {
        NtSetInformationFile(
            handle.as_raw_handle(),
            &raw mut status_block,
            (&raw const value).cast(),
            VALUE_SIZE,
            class,
        )
    };
    succeeded(status)
}

/// The first `size` bytes of the volume information class `class` of the
/// volume that holds the object of `handle`, through
/// `NtQueryVolumeInformationFile`.
pub(super) fn query_volume(
    handle: BorrowedHandle<'_>,
    class: i32,
    size: usize,
) -> Result<Vec<u8>, Failure> {
    let mut words = vec![0_u64; size.div_ceil(8)];
    let length = capacity(&words);
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `words` is a live, writable buffer of at least `length` bytes,
    // aligned to 8 bytes, owned by this frame, and `status_block` a local;
    // the call writes no more than `length` bytes into the one and the
    // other whole, before it returns (it is synchronous for the caller, as
    // NtSetInformationFile is). `handle` is borrowed, so it stays open.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            handle.as_raw_handle(),
            &raw mut status_block,
            words.as_mut_ptr().cast(),
            length,
            class,
        )
    };
    succeeded(status)?;
    Ok(bytes(&words, size))
}

/// Asks `GetFinalPathNameByHandleW` for the path of the object that
/// `handle` holds (normalised, with its drive letter or its server and
/// share), into a buffer of `capacity` UTF-16 units. Returns what the call
/// returned (the length of the path when it fit, or the capacity it needs)
/// and the buffer; `windows_info::final_path` decides on them.
pub(super) fn final_path(
    handle: BorrowedHandle<'_>,
    capacity: usize,
) -> Result<(usize, Vec<u16>), Failure> {
    let mut buffer = vec![0_u16; capacity];
    let length = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: `buffer` is a live, writable buffer of at least `length`
    // UTF-16 units, owned by this frame; the call writes at most `length`
    // units into it (the path and its NUL when they fit, nothing when they
    // do not), before it returns. `handle` is borrowed, so it stays open.
    let returned = unsafe {
        GetFinalPathNameByHandleW(
            handle.as_raw_handle(),
            buffer.as_mut_ptr(),
            length,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    };
    // The call returns 0 on failure, and sets the last error.
    returned_true(BOOL::from(returned != 0))?;
    Ok((usize::try_from(returned).unwrap_or(usize::MAX), buffer))
}

// --- The values of windows_info, proven equal to the bindings' own ----------------

/// Compile-time proof that every constant `windows_info` writes out, and
/// that this module passes to the system, has the value of the Windows SDK
/// as `windows-sys` binds it.
const _: () = {
    use windows_sys::Wdk::Storage::FileSystem as nt;
    use windows_sys::Win32::Foundation as foundation;
    use windows_sys::Win32::Storage::FileSystem as fs;
    assert!(info::FILE_LIST_DIRECTORY == fs::FILE_LIST_DIRECTORY);
    assert!(info::FILE_READ_ATTRIBUTES == fs::FILE_READ_ATTRIBUTES);
    assert!(info::DELETE == fs::DELETE);
    assert!(info::SYNCHRONIZE == fs::SYNCHRONIZE);
    assert!(info::FILE_SHARE_READ == fs::FILE_SHARE_READ);
    assert!(info::FILE_SHARE_WRITE == fs::FILE_SHARE_WRITE);
    assert!(info::FILE_SHARE_DELETE == fs::FILE_SHARE_DELETE);
    assert!(info::FILE_DIRECTORY_FILE == nt::FILE_DIRECTORY_FILE);
    assert!(info::FILE_SYNCHRONOUS_IO_NONALERT == nt::FILE_SYNCHRONOUS_IO_NONALERT);
    assert!(info::FILE_NON_DIRECTORY_FILE == nt::FILE_NON_DIRECTORY_FILE);
    assert!(info::FILE_COMPLETE_IF_OPLOCKED == nt::FILE_COMPLETE_IF_OPLOCKED);
    assert!(info::FILE_OPEN_REPARSE_POINT == nt::FILE_OPEN_REPARSE_POINT);
    assert!(info::OBJ_CASE_INSENSITIVE == foundation::OBJ_CASE_INSENSITIVE);
    assert!(info::FILE_FLAG_BACKUP_SEMANTICS == fs::FILE_FLAG_BACKUP_SEMANTICS);
    assert!(info::FILE_ATTRIBUTE_READONLY == fs::FILE_ATTRIBUTE_READONLY);
    assert!(info::FILE_ATTRIBUTE_DIRECTORY == fs::FILE_ATTRIBUTE_DIRECTORY);
    assert!(info::FILE_ATTRIBUTE_REPARSE_POINT == fs::FILE_ATTRIBUTE_REPARSE_POINT);
    assert!(info::FILE_TYPE_DISK == fs::FILE_TYPE_DISK);
    assert!(info::FILE_TYPE_CHAR == fs::FILE_TYPE_CHAR);
    assert!(info::FILE_TYPE_PIPE == fs::FILE_TYPE_PIPE);
    assert!(info::FILE_STANDARD_INFO == fs::FileStandardInfo);
    assert!(info::FILE_STREAM_INFO == fs::FileStreamInfo);
    assert!(info::FILE_ATTRIBUTE_TAG_INFO == fs::FileAttributeTagInfo);
    assert!(info::FILE_ID_BOTH_DIRECTORY_INFO == fs::FileIdBothDirectoryInfo);
    assert!(info::FILE_ID_BOTH_DIRECTORY_RESTART_INFO == fs::FileIdBothDirectoryRestartInfo);
    assert!(info::FILE_FULL_DIRECTORY_INFO == fs::FileFullDirectoryInfo);
    assert!(info::FILE_FULL_DIRECTORY_RESTART_INFO == fs::FileFullDirectoryRestartInfo);
    assert!(info::FILE_ID_INFO == fs::FileIdInfo);
    assert!(info::FILE_DISPOSITION_INFORMATION == nt::FileDispositionInformation);
    assert!(info::FILE_DISPOSITION_INFORMATION_EX == nt::FileDispositionInformationEx);
    assert!(info::FILE_DISPOSITION_DELETE == nt::FILE_DISPOSITION_DELETE);
    assert!(info::FILE_DISPOSITION_POSIX_SEMANTICS == nt::FILE_DISPOSITION_POSIX_SEMANTICS);
    assert!(info::FILE_FS_DEVICE_INFORMATION == nt::FileFsDeviceInformation);
    assert!(info::ERROR_INVALID_FUNCTION == foundation::ERROR_INVALID_FUNCTION);
    assert!(info::ERROR_FILE_NOT_FOUND == foundation::ERROR_FILE_NOT_FOUND);
    assert!(info::ERROR_NO_MORE_FILES == foundation::ERROR_NO_MORE_FILES);
    assert!(info::ERROR_SHARING_VIOLATION == foundation::ERROR_SHARING_VIOLATION);
    assert!(info::ERROR_LOCK_VIOLATION == foundation::ERROR_LOCK_VIOLATION);
    assert!(info::ERROR_HANDLE_EOF == foundation::ERROR_HANDLE_EOF);
    assert!(info::ERROR_NOT_SUPPORTED == foundation::ERROR_NOT_SUPPORTED);
    assert!(info::ERROR_INVALID_PARAMETER == foundation::ERROR_INVALID_PARAMETER);
    assert!(info::ERROR_INVALID_LEVEL == foundation::ERROR_INVALID_LEVEL);
    assert!(info::ERROR_MORE_DATA == foundation::ERROR_MORE_DATA);
    assert!(info::STATUS_DELETE_PENDING == foundation::STATUS_DELETE_PENDING.cast_unsigned());
    assert!(
        info::STATUS_FILE_IS_A_DIRECTORY == foundation::STATUS_FILE_IS_A_DIRECTORY.cast_unsigned()
    );
    assert!(info::STATUS_FILE_DELETED == foundation::STATUS_FILE_DELETED.cast_unsigned());
};
