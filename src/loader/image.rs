// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
//! Checked addressing within a live mapped image.
#![deny(unsafe_op_in_unsafe_fn)]
use super::{IMAGE_NT_HEADERS, LoadResult};
use std::{ffi::CStr, mem::size_of, slice};
use windows_sys::Win32::Foundation::ERROR_BAD_EXE_FORMAT;

// Only the loader constructs this view. It owns no allocation; Module controls
// allocation lifetime and grants temporary borrows to resource readers.
pub(crate) struct Image {
    pub(super) headers: *mut IMAGE_NT_HEADERS,
    pub(super) base: *mut u8,
    pub(super) size: usize,
}

impl Image {
    pub(crate) unsafe fn address<T>(&self, rva: usize, count: usize) -> LoadResult<*mut T> {
        // SAFETY: the loader constructs this view from a live allocation. Bounds
        // are checked before pointer arithmetic; callers establish readability,
        // writability, alignment and T's validity before dereferencing it.
        unsafe {
            let length = size_of::<T>()
                .checked_mul(count)
                .ok_or(ERROR_BAD_EXE_FORMAT)?;
            if rva > self.size || length > self.size - rva {
                return Err(ERROR_BAD_EXE_FORMAT);
            }
            Ok(self.base.add(rva).cast())
        }
    }

    pub(crate) unsafe fn directory(&self, index: usize) -> (usize, usize) {
        // SAFETY: the caller keeps validated headers live and readable, and
        // supplies an index into the fixed PE directory array.
        unsafe {
            let directory = &(*self.headers).OptionalHeader.DataDirectory[index];
            (directory.VirtualAddress as usize, directory.Size as usize)
        }
    }

    /// Read only through the terminator, without borrowing the rest of the image.
    /// The caller must keep the string's bytes readable and stable.
    pub(super) unsafe fn c_string(&self, rva: usize) -> LoadResult<&CStr> {
        let pointer = unsafe { self.address::<u8>(rva, 1)? };
        for length in 0..self.size - rva {
            // SAFETY: each byte is in the image; the caller guarantees readable
            // string metadata. Stop before any following section or page.
            if unsafe { pointer.add(length).read() } == 0 {
                // SAFETY: the scan read exactly these initialized bytes and
                // the caller prevents concurrent metadata mutation.
                let bytes = unsafe { slice::from_raw_parts(pointer, length + 1) };
                return CStr::from_bytes_with_nul(bytes).map_err(|_| ERROR_BAD_EXE_FORMAT);
            }
        }
        Err(ERROR_BAD_EXE_FORMAT)
    }
}
