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
//! | [`open_relative`]    | `NtOpenFile` (through [`open_object`]) | opens one name relative to a directory handle (`RootDirectory`), exactly as listed, never following a reparse point, with the access, sharing and options asked for; keeps the `NTSTATUS` |
//! | [`reopen`]           | `NtOpenFile` (through [`open_object`]) | opens again the object that a handle holds (the empty name relative to it), with the access, sharing and options asked for: the parent of the target, pinned, which `CreateFileW` cannot open completing at once on an oplock |
//! | (inside them)        | `OwnedHandle::from_raw_handle`     | takes ownership of the handle the open created |
//! | [`failure`]          | `RtlNtStatusToDosError`            | the Windows error code of an `NTSTATUS`, which the standard library turns into an error kind |
//! | [`query`]            | `GetFileInformationByHandleEx`     | attributes and reparse tag, identity, streams, pending deletion, and the listing through the handle |
//! | [`query_classic`]    | `GetFileInformationByHandle`       | the identity where `FileIdInfo` is unknown, and the 64-bit file index that a listing's identifier is compared with |
//! | [`file_type`]        | `GetFileType`                      | tells a file on a disk from a device or a pipe |
//! | [`set_information`]  | `NtSetInformationFile`             | the disposition (deletion), through the handle that examined the object, and only in the removal (the check never sets anything); keeps the `NTSTATUS` |
//! | [`cancel_synchronous_io`] | `CancelSynchronousIo`         | ends the wait of the waiter's thread on another program's opportunistic lock (see `windows_info::Waiter`) |
//! | [`query_volume`]     | `NtQueryVolumeInformationFile`     | the characteristics of the volume's device, which tell a network share, and the attributes of its file system, which tell whether it knows POSIX deletion |
//! | [`final_path`]       | `GetFinalPathNameByHandleW`        | the path of the open parent of the target, read back from its handle |
//! | [`windows_directory`] | `GetSystemWindowsDirectoryW`      | the folder of Windows, whose drive's root a cleaning refuses as the root of the system |
//! | [`pending_renames`]  | `RegGetValueW`                     | the list of the files that Windows renames or deletes at its next start (`PendingFileRenameOperations` and `PendingFileRenameOperations2`), which are never junk (`crate::pending`) |
//! | [`query_dos_device`] | `QueryDosDeviceW`                  | the names of the system's devices, and the device that each drive or volume name stands for, by which an entry of that list in the form `\Device\…` is resolved (`crate::pending`) |
//!
//! The tests add two calls of their own (`oplocks`, compiled for the tests
//! alone): `DeviceIoControl`, which takes an opportunistic lock as another
//! program would, and `GetOverlappedResult`, which waits for its break. For
//! the tests alone too, every function above notes in a journal of its
//! thread what kind of call it makes (`journal`), so that a test can prove
//! that the check, and a dry run, make no call that changes anything.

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
    GetFileInformationByHandleEx, GetFileType, GetFinalPathNameByHandleW, QueryDosDeviceW,
    VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::IO::{CancelSynchronousIo, IO_STATUS_BLOCK};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_MULTI_SZ, RegGetValueW};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::core::BOOL;

use super::super::windows_info::{self as info, Failure, Reading, SingleName};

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

/// The name that [`open_object`] opens relative to its root handle.
#[derive(Debug, Clone, Copy)]
enum ObjectName<'a> {
    /// One name, checked by `windows_info::single_name`, which alone makes
    /// a [`SingleName`]: an entry of the root directory.
    Single(SingleName<'a>),
    /// No name at all: the object that the root handle holds, opened again
    /// with other access and sharing, wherever it now lies.
    Itself,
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
    open_object(root, ObjectName::Single(name), access, share, options)
}

/// Opens again the object that `handle` holds, with `access`, the sharing
/// `share` and the open options `options` (the empty name relative to the
/// handle, as `ReOpenFile` opens it): used for the parent of the target,
/// which `CreateFileW` finds by its path, following links, but cannot open
/// completing at once on another program's opportunistic lock (finding PW2
/// of the final review), as the folders the walk holds must be opened.
pub(super) fn reopen(
    handle: BorrowedHandle<'_>,
    access: u32,
    share: u32,
    options: u32,
) -> Result<OwnedHandle, Failure> {
    open_object(handle, ObjectName::Itself, access, share, options)
}

/// `NtOpenFile` of `name` relative to `root`, with `access`, the sharing
/// `share` and the open options `options`.
fn open_object(
    root: BorrowedHandle<'_>,
    name: ObjectName<'_>,
    access: u32,
    share: u32,
    options: u32,
) -> Result<OwnedHandle, Failure> {
    #[cfg(test)]
    journal::note(journal::Call::Open);
    // The length is counted in bytes in a 16-bit field: SingleName holds
    // the exact size of the name, computed once by single_name from a name
    // short enough for the count to hold whole (a compile-time assertion in
    // windows_info proves it), so the name passed is never shortened. No
    // name at all is a length of 0 and no buffer.
    let (length, buffer) = match name {
        // NtOpenFile never writes through the name; the pointer is mutable
        // only because the structure's field is.
        ObjectName::Single(name) => (name.bytes(), name.units().as_ptr().cast_mut()),
        ObjectName::Itself => (0, ptr::null_mut()),
    };
    let object_name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: buffer,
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
    // as it reads `object_name` through it, and through that `length` bytes
    // of `buffer`: for a single name, the units of the SingleName, a slice
    // borrowed for this call whose size in bytes is exactly that length
    // (single_name computed it from the slice itself); for the object
    // itself, no byte at all, through a null buffer of length 0, which the
    // system reads as the empty name. `root` is a borrowed handle, so it
    // stays open for the call. The call is synchronous: nothing is written
    // after it returns.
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
    #[cfg(test)]
    journal::note(journal::Call::of_query(class));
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
    #[cfg(test)]
    journal::note(journal::Call::Query);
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
    #[cfg(test)]
    journal::note(journal::Call::Query);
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
    #[cfg(test)]
    journal::note(journal::Call::Set);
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

/// Cancels the synchronous I/O that the thread `thread` is waiting on, if
/// it is waiting on any (`CancelSynchronousIo`): the call it is making then
/// returns `STATUS_CANCELLED`, if it was waiting at a point where it can be
/// cancelled (another program's opportunistic lock is one; measured on
/// Windows 11: it returns within a millisecond).
///
/// Whether anything was cancelled is of no consequence: the waiter cancels
/// again and again until the call answers, and reads what the call did
/// from its answer and from the system, never from this (see
/// `windows_info::Waiter`). A thread waiting on nothing cancellable makes
/// the call fail with `ERROR_NOT_FOUND`, which is ignored.
pub(super) fn cancel_synchronous_io(thread: BorrowedHandle<'_>) {
    #[cfg(test)]
    journal::note(journal::Call::Cancel);
    // SAFETY: CancelSynchronousIo takes the thread's handle by value and
    // reads no memory of the caller. `thread` is borrowed from the
    // JoinHandle of a thread that this process started (the standard
    // library opens it with every right, THREAD_TERMINATE among them, which
    // the call needs), so it is open, and names that thread, for the whole
    // call, whether or not the thread has ended.
    let _cancelled = unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
}

/// The first `size` bytes of the volume information class `class` of the
/// volume that holds the object of `handle`, through
/// `NtQueryVolumeInformationFile`.
pub(super) fn query_volume(
    handle: BorrowedHandle<'_>,
    class: i32,
    size: usize,
) -> Result<Vec<u8>, Failure> {
    #[cfg(test)]
    journal::note(journal::Call::Query);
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
    #[cfg(test)]
    journal::note(journal::Call::Query);
    let mut buffer = vec![0_u16; capacity];
    let length = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: `buffer` is a live, writable buffer of `length` UTF-16 units,
    // owned by this frame; the call is told its capacity, `length`, and
    // writes nothing beyond it, before it returns. What it writes within it
    // when the path does not fit is not documented, and is never read:
    // `windows_info::final_path` reads the buffer only where the length
    // returned shows that the path fitted. `handle` is borrowed, so it stays
    // open (review finding F13).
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

/// Asks `GetSystemWindowsDirectoryW` for the path of the folder of Windows
/// (that of the system, not of a user's session), into a buffer of
/// `capacity` UTF-16 units. Returns what the call returned (the length of
/// the path when it fit, or the capacity it needs) and the buffer;
/// `windows_info::final_path` decides on them, as for the path of a handle.
pub(super) fn windows_directory(capacity: usize) -> Result<(usize, Vec<u16>), Failure> {
    #[cfg(test)]
    journal::note(journal::Call::Query);
    let mut buffer = vec![0_u16; capacity];
    let length = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: `buffer` is a live, writable buffer of `length` UTF-16 units,
    // owned by this frame; the call is told its capacity, `length`, and
    // writes nothing beyond it, before it returns. What it writes within it
    // when the path does not fit is not documented, and is never read:
    // `windows_info::final_path` reads the buffer only where the length
    // returned shows that the path fitted (review finding F13). It takes no
    // handle.
    let returned = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), length) };
    // The call returns 0 on failure, and sets the last error.
    returned_true(BOOL::from(returned != 0))?;
    Ok((usize::try_from(returned).unwrap_or(usize::MAX), buffer))
}

/// The key of the list of reboot operations, under `HKEY_LOCAL_MACHINE`, in
/// UTF-16 with its NUL.
const SESSION_MANAGER: [u16; 49] = utf16z(r"SYSTEM\CurrentControlSet\Control\Session Manager");

/// The value of the list of reboot operations, in UTF-16 with its NUL.
const PENDING_FILE_RENAME_OPERATIONS: [u16; 28] = utf16z("PendingFileRenameOperations");

/// The second value of the list, which the session manager reads after the
/// first, as one list (review finding R2), in UTF-16 with its NUL.
const PENDING_FILE_RENAME_OPERATIONS_2: [u16; 29] = utf16z("PendingFileRenameOperations2");

/// The UTF-16 units of the ASCII text `text`, and a NUL, at compile time;
/// `N` must be its length and one (the build fails otherwise).
const fn utf16z<const N: usize>(text: &str) -> [u16; N] {
    let bytes = text.as_bytes();
    assert!(bytes.len() + 1 == N, "the length of the text and its NUL");
    let mut units = [0_u16; N];
    let mut index = 0;
    while index < bytes.len() {
        assert!(bytes[index].is_ascii(), "ASCII text");
        units[index] = bytes[index] as u16;
        index += 1;
    }
    units
}

/// Asks `RegGetValueW` for the value `PendingFileRenameOperations` of
/// `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager` (or, where
/// `second`, `PendingFileRenameOperations2`), a multi-string, into a buffer
/// of at least `capacity` bytes: the size in bytes that the call wrote, and
/// the buffer; where the buffer is too small (`ERROR_MORE_DATA`), the size
/// in bytes that the value needs, as the call reports it; or the call's
/// failure (`ERROR_FILE_NOT_FOUND` where the key or the value is absent).
/// `windows_info::pending_value` decides on them.
pub(super) fn pending_renames(second: bool, capacity: usize) -> Result<Reading, Failure> {
    if second {
        session_value(&PENDING_FILE_RENAME_OPERATIONS_2, capacity)
    } else {
        session_value(&PENDING_FILE_RENAME_OPERATIONS, capacity)
    }
}

/// Asks `RegGetValueW` for the value named `name` (UTF-16, with its NUL)
/// of the key of the session manager, a multi-string, into a buffer of at
/// least `capacity` bytes, as [`pending_renames`] describes. The name is a
/// parameter so that the tests can ask for a value that cannot be read;
/// nothing else asks for any value but that list.
fn session_value(name: &[u16], capacity: usize) -> Result<Reading, Failure> {
    #[cfg(test)]
    journal::note(journal::Call::Query);
    // The call reads the name up to its NUL, and no further.
    assert!(name.last() == Some(&0), "a name with its NUL");
    let mut buffer = vec![0_u16; capacity.div_ceil(2)];
    let mut size = u32::try_from(buffer.len().saturating_mul(2)).unwrap_or(u32::MAX);
    // SAFETY: the key is a NUL-terminated UTF-16 constant of this module,
    // which lives for the whole program, and the value's name `name` is
    // borrowed for the whole call and ends with a NUL (asserted above), so
    // the call reads nothing beyond either; `buffer` is a live, writable
    // buffer of at least `size` bytes, owned by this frame, and `size` is a
    // live u32 of this frame, through which the call reads the buffer's
    // size and writes the size it wrote (or, the buffer being too small,
    // the size it needs); the call writes nothing beyond `size` bytes into
    // `buffer`, and nothing after it returns (what it leaves in a buffer too
    // small is never read). The type is not asked for (a null pointer,
    // which the call allows): RRF_RT_REG_MULTI_SZ restricts the value to a
    // multi-string.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            SESSION_MANAGER.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_MULTI_SZ,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &raw mut size,
        )
    };
    let size = usize::try_from(size).unwrap_or(usize::MAX);
    match status {
        0 => Ok(Reading::Read(size, buffer)),
        info::ERROR_MORE_DATA => Ok(Reading::Needs(size)),
        _ => Err(Failure::win32(status)),
    }
}

/// Asks `QueryDosDeviceW` for the device that the DOS device name `name`
/// (UTF-16, with its NUL: `C:`, `Volume{…}`) stands for, or, where `name`
/// is `None`, for every DOS device name, into a buffer of `capacity`
/// UTF-16 units: the units the call stored (its strings, each with its NUL,
/// and the NUL that ends them), and the buffer; or the call's failure
/// (`ERROR_INSUFFICIENT_BUFFER` where the buffer is too small).
/// `windows_info::device_map` decides on them.
pub(super) fn query_dos_device(
    name: Option<&[u16]>,
    capacity: usize,
) -> Result<(usize, Vec<u16>), Failure> {
    #[cfg(test)]
    journal::note(journal::Call::Query);
    // The call reads the name up to its NUL, and no further.
    assert!(
        name.is_none_or(|name| name.last() == Some(&0)),
        "a name with its NUL"
    );
    let mut buffer = vec![0_u16; capacity];
    let length = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: the name is either a null pointer, which the call allows (it
    // then lists every DOS device name), or `name`, borrowed for the whole
    // call and ending with a NUL (asserted above), so the call reads
    // nothing beyond it; `buffer` is a live, writable buffer of `length`
    // UTF-16 units, owned by this frame, of which the call is told the
    // capacity, and it writes nothing beyond it, before it returns (what it
    // leaves in a buffer too small is never read). It takes no handle.
    let stored = unsafe {
        QueryDosDeviceW(
            name.map_or(ptr::null(), <[u16]>::as_ptr),
            buffer.as_mut_ptr(),
            length,
        )
    };
    // The call returns 0 on failure, and sets the last error.
    returned_true(BOOL::from(stored != 0))?;
    Ok((usize::try_from(stored).unwrap_or(usize::MAX), buffer))
}

#[cfg(test)]
mod tests {
    //! Tests of what this module computes itself, at run time as well as
    //! at compile time, and of readings of the registry that fail and that
    //! succeed.

    use super::*;

    /// The texts in UTF-16 are made at run time as at compile time: each
    /// unit of the ASCII text, then a NUL; the constants passed to the
    /// system are those texts.
    #[test]
    fn texts_are_made_in_utf16_with_their_nul() {
        assert_eq!(utf16z::<4>("abc"), [0x61, 0x62, 0x63, 0]);
        assert_eq!(utf16z::<1>(""), [0]);
        let key: [u16; 49] = utf16z(r"SYSTEM\CurrentControlSet\Control\Session Manager");
        assert_eq!(key, SESSION_MANAGER);
        assert_eq!(
            String::from_utf16(&key[..48]).expect("UTF-16"),
            r"SYSTEM\CurrentControlSet\Control\Session Manager"
        );
        let value: [u16; 28] = utf16z("PendingFileRenameOperations");
        assert_eq!(value, PENDING_FILE_RENAME_OPERATIONS);
        let second: [u16; 29] = utf16z("PendingFileRenameOperations2");
        assert_eq!(second, PENDING_FILE_RENAME_OPERATIONS_2);
    }

    /// Both values of the list are asked for through the same call: absent
    /// on most machines (the pipeline's runners have no restart pending),
    /// or read; never refused to a user who may read the key.
    #[test]
    fn both_values_of_the_list_are_asked_for() {
        for second in [false, true] {
            let answer = pending_renames(second, 4096);
            assert!(
                answer.is_ok()
                    || matches!(&answer, Err(failure) if failure.code == info::ERROR_FILE_NOT_FOUND),
                "{second}: {answer:?}"
            );
        }
    }

    /// `QueryDosDeviceW` lists every DOS device name, the system's drive
    /// among them, and names the device that the drive stands for; a buffer
    /// too small is the call's failure, `ERROR_INSUFFICIENT_BUFFER`, and a
    /// name that stands for nothing is refused.
    #[test]
    fn dos_devices_are_queried() {
        let drive = std::env::var("SystemDrive").expect("Windows sets SystemDrive");
        let (stored, buffer) = query_dos_device(None, 1 << 20).expect("every name");
        let names = String::from_utf16_lossy(&buffer[..stored]);
        assert!(
            names
                .split('\0')
                .any(|name| name.eq_ignore_ascii_case(&drive)),
            "{drive} among the names"
        );
        let asked: Vec<u16> = drive.encode_utf16().chain([0]).collect();
        let (stored, buffer) = query_dos_device(Some(&asked), 4096).expect("its device");
        let device = String::from_utf16_lossy(&buffer[..stored]);
        assert!(device.starts_with(r"\Device\"), "{device}");
        let small = query_dos_device(None, 2).expect_err("too small");
        assert_eq!(small.code, info::ERROR_INSUFFICIENT_BUFFER);
        let nothing: [u16; 21] = utf16z("JetsamNoSuchDevice00");
        assert!(query_dos_device(Some(&nothing), 4096).is_err());
    }

    /// A value of the session manager that cannot be read (here, one that
    /// the key does not hold) is the call's failure, as the system reported
    /// it; the reading of the list answers it absent, as it answers the
    /// list's own absence. Nothing is written to the registry.
    #[test]
    fn values_that_cannot_be_read_are_failures() {
        let absent: [u16; 26] = utf16z("JetsamNoSuchValueAnywhere");
        let failure = session_value(&absent, 4096).expect_err("no such value");
        assert_eq!(failure.code, info::ERROR_FILE_NOT_FOUND);
        assert_eq!(failure.status, None);
        assert_eq!(
            info::pending_value(|capacity| session_value(&absent, capacity)).expect("read"),
            None
        );
    }

    /// A multi-string value that every Windows keeps in the key of the
    /// session manager, `BootExecute` (by default `autocheck autochk *`,
    /// the programs that the session manager runs as the system starts),
    /// is read in full, through the same call as the list of pending
    /// operations. This tests the reading that succeeds on every machine,
    /// whether or not a restart is pending on it: the pipeline's runners
    /// have no such list, so the list's own reading meets only its absence
    /// there. Nothing is written to the registry.
    #[test]
    fn values_that_exist_are_read_in_full() {
        let present: [u16; 12] = utf16z("BootExecute");
        let (size, buffer) = session_value(&present, 4096)
            .expect("BootExecute is read")
            .read()
            .expect("BootExecute fits in 4 KiB");
        // Too small a buffer: the size that the value needs, reported; for a
        // multi-string it may be more than the data (room for terminators
        // that the call may add), and a reading at that size gives the data.
        let reported = session_value(&present, 2)
            .expect("asked")
            .needs()
            .expect("too small");
        assert!(reported >= size, "{reported} {size}");
        let (again, read) = session_value(&present, reported)
            .expect("read at the size reported")
            .read()
            .expect("it fits");
        assert_eq!(read[..again / 2], buffer[..size / 2]);
        // The call reports the bytes it wrote: whole UTF-16 units, within
        // the buffer, and at least the NUL that ends every multi-string.
        assert_eq!(size % 2, 0, "{size}");
        assert!(size >= 2 && size <= buffer.len() * 2, "{size}");
        let units = &buffer[..size / 2];
        assert_eq!(units.last(), Some(&0), "a multi-string ends with a NUL");
        String::from_utf16(units).expect("the value is UTF-16");
    }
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
    assert!(info::FILE_FS_ATTRIBUTE_INFORMATION == nt::FileFsAttributeInformation);
    assert!(
        info::FILE_SUPPORTS_POSIX_UNLINK_RENAME
            == windows_sys::Win32::System::SystemServices::FILE_SUPPORTS_POSIX_UNLINK_RENAME
    );
    assert!(info::ERROR_INVALID_FUNCTION == foundation::ERROR_INVALID_FUNCTION);
    assert!(info::ERROR_FILE_NOT_FOUND == foundation::ERROR_FILE_NOT_FOUND);
    assert!(info::ERROR_ACCESS_DENIED == foundation::ERROR_ACCESS_DENIED);
    assert!(info::ERROR_WRITE_PROTECT == foundation::ERROR_WRITE_PROTECT);
    assert!(info::ERROR_NETWORK_ACCESS_DENIED == foundation::ERROR_NETWORK_ACCESS_DENIED);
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
    assert!(info::STATUS_CANCELLED == foundation::STATUS_CANCELLED.cast_unsigned());
    assert!(info::STATUS_CANNOT_DELETE == foundation::STATUS_CANNOT_DELETE.cast_unsigned());
};

// --- The journal of the system calls of a thread (the tests alone) -----------------

/// The kind of every system call that a thread makes through this module,
/// kept while a test asks for it: what proves, on the real system, that the
/// check and a dry run change nothing at all (the owner's decision of 1st
/// December 2026: the check makes no disposition, no mark and no write of
/// any kind; it opens, reads and closes). Compiled for the tests alone.
///
/// Every function of this module notes its call here, on the thread that
/// makes it; the backend notes, on the walk's thread, each disposition
/// that it hands to the waiter's thread (`windows.rs`, `Held::set`), so
/// that the journal of the walk's thread holds every write that the walk
/// asks for, wherever it is made. Handles are closed by `OwnedHandle`
/// (`CloseHandle`), which changes nothing on the file system, and is not
/// noted. A thread keeps a journal only while [`journal::kept`] runs on
/// it, so that the tests that run at once on other threads do not mix
/// their calls into it.
#[cfg(test)]
pub(in super::super) mod journal {
    use std::cell::RefCell;

    use super::super::super::windows_info as info;

    /// The kind of a system call, as it bears on the file system.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(in super::super::super) enum Call {
        /// An open (`NtOpenFile`): it creates a handle, and changes nothing.
        Open,
        /// A query that reads an object or its volume
        /// (`GetFileInformationByHandleEx` of a class that is no listing,
        /// `GetFileInformationByHandle`, `GetFileType`,
        /// `NtQueryVolumeInformationFile`, `GetFinalPathNameByHandleW`).
        Query,
        /// A listing of a directory through its handle
        /// (`GetFileInformationByHandleEx` of a directory class).
        Listing,
        /// A disposition (`NtSetInformationFile`): the one call that
        /// changes the file system.
        Set,
        /// A cancellation of the waiter's thread's call
        /// (`CancelSynchronousIo`).
        Cancel,
    }

    impl Call {
        /// The kind of a query of the information class `class`: a listing
        /// for the directory classes, a query for every other.
        pub(in super::super::super) const fn of_query(class: i32) -> Self {
            match class {
                info::FILE_ID_BOTH_DIRECTORY_INFO
                | info::FILE_ID_BOTH_DIRECTORY_RESTART_INFO
                | info::FILE_FULL_DIRECTORY_INFO
                | info::FILE_FULL_DIRECTORY_RESTART_INFO => Self::Listing,
                _ => Self::Query,
            }
        }
    }

    thread_local! {
        /// The journal of this thread, while a test keeps one.
        static KEPT: RefCell<Option<Vec<Call>>> = const { RefCell::new(None) };
    }

    /// Notes `call` in the journal of this thread, if it keeps one.
    pub(in super::super::super) fn note(call: Call) {
        KEPT.with_borrow_mut(|kept| {
            if let Some(calls) = kept {
                calls.push(call);
            }
        });
    }

    /// Runs `run` on this thread, keeping its journal meanwhile: what `run`
    /// returned, and the kind of every system call it made on this thread,
    /// in order (dispositions handed to the waiter's thread included).
    pub(in super::super::super) fn kept<T>(run: impl FnOnce() -> T) -> (T, Vec<Call>) {
        KEPT.set(Some(Vec::new()));
        let returned = run();
        (returned, KEPT.take().unwrap_or_default())
    }
}

// --- Opportunistic locks, as another program takes them (the tests alone) ---------

/// The calls with which the tests hold an opportunistic lock on an entry as
/// another program would (a reader with a read-handle lock, a writer with a
/// write-caching one), and wait for its break: the stalls of findings RW-1,
/// PW1 and PW2 of the final review, staged on the real system. Compiled for
/// the tests alone.
#[cfg(test)]
pub(in super::super) mod oplocks {
    use std::io;
    use std::mem::offset_of;
    use std::os::windows::io::{AsRawHandle as _, BorrowedHandle};
    use std::ptr;

    use windows_sys::Win32::Foundation::ERROR_IO_PENDING;
    use windows_sys::Win32::System::IO::{DeviceIoControl, GetOverlappedResult, OVERLAPPED};

    /// `FSCTL_REQUEST_OPLOCK` of `winioctl.h`: the request of an oplock of
    /// any level, with the buffers below.
    const FSCTL_REQUEST_OPLOCK: u32 = 0x0009_0240;
    /// The size of a `REQUEST_OPLOCK_INPUT_BUFFER`.
    const INPUT_SIZE: u32 = 12;
    /// The size of a `REQUEST_OPLOCK_OUTPUT_BUFFER`, padded.
    const OUTPUT_SIZE: u32 = 24;

    /// The levels of an oplock: `OPLOCK_LEVEL_CACHE_READ`...
    pub(in super::super::super) const READ: u32 = 1;
    /// ...`OPLOCK_LEVEL_CACHE_HANDLE`...
    pub(in super::super::super) const HANDLE: u32 = 2;
    /// ...and `OPLOCK_LEVEL_CACHE_WRITE`.
    pub(in super::super::super) const WRITE: u32 = 4;

    /// The memory of one request, which the system writes when the request
    /// completes, whenever that is (the break, or the closing of the
    /// handle): the input and output buffers and the `OVERLAPPED`.
    struct Request {
        /// The `REQUEST_OPLOCK_INPUT_BUFFER`.
        input: [u8; 12],
        /// The `REQUEST_OPLOCK_OUTPUT_BUFFER`.
        output: [u8; 24],
        /// The `OVERLAPPED` of the request.
        overlapped: OVERLAPPED,
    }

    /// An oplock granted, until its break: the address of its request's
    /// memory, which is never freed (see [`request`]).
    pub(in super::super::super) struct Oplock(*mut Request);

    /// Requests an oplock of the `level` (a combination of [`READ`],
    /// [`HANDLE`] and [`WRITE`]) on the object that `handle` holds, a handle
    /// opened for overlapped I/O (`FILE_FLAG_OVERLAPPED`): granted when the
    /// system answers `ERROR_IO_PENDING`, which it keeps pending until the
    /// oplock breaks or the handle closes.
    ///
    /// The memory of the request is leaked on purpose: the system writes
    /// into it when the request completes, which may be after the handle has
    /// been closed and the test has ended, and memory that is never freed
    /// can never be written once something else lives there. A test leaks
    /// a few dozen bytes per oplock.
    pub(in super::super::super) fn request(handle: BorrowedHandle<'_>, level: u32) -> Oplock {
        let mut input = [0_u8; 12];
        // StructureVersion 1, StructureLength 12, the level, and
        // REQUEST_OPLOCK_INPUT_FLAG_REQUEST (1).
        input[..2].copy_from_slice(&1_u16.to_le_bytes());
        input[2..4].copy_from_slice(&12_u16.to_le_bytes());
        input[4..8].copy_from_slice(&level.to_le_bytes());
        input[8..12].copy_from_slice(&1_u32.to_le_bytes());
        let leaked = Box::into_raw(Box::new(Request {
            input,
            output: [0; 24],
            overlapped: OVERLAPPED::default(),
        }));
        // The addresses of the fields, by their offsets within the one
        // allocation, so that no reference to memory the system writes is
        // ever made (the structure is aligned as its OVERLAPPED is, so the
        // field's address is aligned too).
        let input = leaked
            .wrapping_byte_add(offset_of!(Request, input))
            .cast::<u8>();
        let output = leaked
            .wrapping_byte_add(offset_of!(Request, output))
            .cast::<u8>();
        let overlapped = leaked
            .wrapping_byte_add(offset_of!(Request, overlapped))
            .cast::<OVERLAPPED>();
        // SAFETY: the three pointers lie within the allocation of `leaked`,
        // which comes from Box::into_raw and is never freed, so its fields
        // live for as long as the process: the system reads INPUT_SIZE (12)
        // bytes at `input`, a field of exactly 12 bytes, and may write
        // OUTPUT_SIZE (24) bytes at `output`, a field of exactly 24, and the
        // OVERLAPPED at `overlapped`, whenever the request completes, now or
        // after this function returns; nothing else ever reads or writes
        // them through a reference. No count of bytes is asked for (null),
        // as an overlapped call may. `handle` is borrowed, so it stays open
        // for the call.
        let granted = unsafe {
            DeviceIoControl(
                handle.as_raw_handle(),
                FSCTL_REQUEST_OPLOCK,
                input.cast_const().cast(),
                INPUT_SIZE,
                output.cast(),
                OUTPUT_SIZE,
                ptr::null_mut(),
                overlapped,
            )
        };
        let error = io::Error::last_os_error();
        // An assertion, not an error returned: every caller expects success,
        // and a helper of the tests whose failure is a panic leaves no line
        // that only a failure would run (the pipeline measures every line).
        let pending = granted == 0 && error.raw_os_error() == i32::try_from(ERROR_IO_PENDING).ok();
        assert!(pending, "the oplock was not granted: {granted}, {error}");
        Oplock(leaked)
    }

    /// Waits until the request of `oplock`, made through `handle`, completes:
    /// the oplock is broken (another open, or a disposition, asked for what
    /// it covered), or the handle was closed. The holder that steps aside
    /// closes its handle when this returns.
    pub(in super::super::super) fn broken(handle: BorrowedHandle<'_>, oplock: &Oplock) {
        let mut transferred = 0_u32;
        let overlapped = oplock
            .0
            .wrapping_byte_add(offset_of!(Request, overlapped))
            .cast::<OVERLAPPED>()
            .cast_const();
        // SAFETY: `overlapped` is the OVERLAPPED of the request made through
        // this very handle, within memory that is never freed (see
        // `request`); the call reads it, and waits (TRUE) on the handle,
        // which the system signals when that request, the only one pending
        // on it, completes, and writes one u32 into `transferred`, a local.
        // `handle` is borrowed, so it stays open for the call.
        let completed = unsafe {
            GetOverlappedResult(handle.as_raw_handle(), overlapped, &raw mut transferred, 1)
        };
        let error = io::Error::last_os_error();
        // An assertion, not an error returned: every caller expects success,
        // and a helper of the tests whose failure is a panic leaves no line
        // that only a failure would run (the pipeline measures every line).
        assert!(completed != 0, "the request did not complete: {error}");
    }
}

// --- Loaded images, as a running program holds them (the tests alone) -------------

/// The call with which a running test program keeps a copy of a DLL loaded,
/// as an installer keeps loaded what it extracted into a folder of
/// temporary files: the refusal of finding RW-3 of the final review, staged
/// on the real system. Compiled for the tests alone.
#[cfg(test)]
pub(in super::super) mod images {
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::Path;

    use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;

    /// Loads the DLL at `path` into this process, and keeps it loaded for
    /// as long as the process runs (it is never freed: the process that
    /// calls this exists only to hold it).
    pub(in super::super::super) fn load(path: &Path) {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: `wide` is a NUL-terminated UTF-16 string that lives until
        // the call returns, which reads it and nothing else. The module
        // handle returned is never freed, so no code of the DLL is unloaded
        // while anything could run it; the DLL is a copy of one of the
        // system's own, whose initialisation does nothing to this process
        // that its loading by the system would not.
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        let error = io::Error::last_os_error();
        // An assertion, not an error returned: every caller expects success,
        // and a helper of the tests whose failure is a panic leaves no line
        // that only a failure would run (the pipeline measures every line).
        assert!(!module.is_null(), "the DLL was not loaded: {error}");
    }
}
