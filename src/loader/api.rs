// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
#![allow(non_snake_case)]
use super::{LoadResult, Module, callbacks::Callbacks, exports, load};
use crate::{
    HMEMORYMODULE, custom_alloc_fn, custom_free_fn, custom_free_library_fn,
    custom_get_proc_address_fn, custom_load_library_fn,
};
use std::{
    ffi::{CStr, c_char, c_void},
    ptr, slice,
};
#[cfg(feature = "module-registration")]
use windows_sys::Win32::Foundation::ERROR_INVALID_NAME;
use windows_sys::Win32::Foundation::{ERROR_INVALID_DATA, SetLastError};

fn report(result: LoadResult<Box<Module>>) -> HMEMORYMODULE {
    match result {
        Ok(module) => Box::into_raw(module).cast(),
        Err(error) => {
            unsafe { SetLastError(error) };
            ptr::null()
        }
    }
}

// Convert external buffers once, at the compatibility boundary. The loader
// borrows bytes and keeps its module owned until every loading phase succeeds.
unsafe fn load_raw(
    data: *const c_void,
    size: usize,
    callbacks: Callbacks,
    name: Option<&[u16]>,
) -> LoadResult<Box<Module>> {
    if data.is_null() || size > isize::MAX as usize {
        return Err(ERROR_INVALID_DATA);
    }
    // SAFETY: the raw entry points require size readable bytes.
    unsafe {
        load(
            slice::from_raw_parts(data.cast::<u8>(), size),
            callbacks,
            name,
        )
    }
}

/// Load a PE image from readable, trusted DLL/EXE bytes.
///
/// # Safety
/// Data must reference size readable bytes of compatible code. Keep the returned
/// handle alive until all calls finish, then release it with MemoryFreeLibrary.
pub unsafe fn MemoryLoadLibrary(data: *const c_void, size: usize) -> HMEMORYMODULE {
    unsafe { report(load_raw(data, size, Callbacks::default(), None)) }
}

/// Load a PE image with custom allocation and dependency callbacks.
///
/// # Safety
/// The input requirements match MemoryLoadLibrary. Callbacks and userdata must
/// remain valid until unload. Allocations must satisfy VirtualAlloc semantics.
#[expect(
    clippy::too_many_arguments,
    reason = "preserve the Rust call signature"
)]
pub unsafe fn MemoryLoadLibraryEx(
    data: *const c_void,
    size: usize,
    alloc: custom_alloc_fn,
    free: custom_free_fn,
    library: custom_load_library_fn,
    resolve: custom_get_proc_address_fn,
    unload: custom_free_library_fn,
    userdata: *mut c_void,
) -> HMEMORYMODULE {
    unsafe {
        report(load_raw(
            data,
            size,
            Callbacks {
                alloc,
                free,
                load_library: library,
                resolve,
                unload,
                userdata,
            },
            None,
        ))
    }
}

#[cfg(feature = "module-registration")]
/// Load a trusted DLL and register its native module identity.
///
/// Name is a UTF-16 stem of 1..=200 ASCII letters, digits, hyphens or underscores.
/// A unique address suffix and .dll are appended. Windows x86/x64/ARM64 MSVC only.
///
/// # Safety
/// Data must satisfy MemoryLoadLibrary requirements. Name must be a readable
/// NUL-terminated UTF-16 string. All native references must end before unload.
pub unsafe fn MemoryLoadLibraryRegistered(
    data: *const c_void,
    size: usize,
    name: *const u16,
) -> HMEMORYMODULE {
    unsafe {
        if name.is_null() {
            SetLastError(ERROR_INVALID_NAME);
            return ptr::null();
        }
        let mut length = 0;
        while length <= 200 && *name.add(length) != 0 {
            length += 1;
        }
        let name = slice::from_raw_parts(name, length);
        if let Err(error) = crate::names::validate(name.iter().copied()) {
            SetLastError(error);
            return ptr::null();
        }
        report(load_raw(data, size, Callbacks::default(), Some(name)))
    }
}

/// Resolve an export by NUL-terminated name or integer ordinal.
///
/// # Safety
/// Handle must be a live module. A name above 65535 must point to a readable C
/// string. The returned pointer is valid only while the module is live.
pub unsafe fn MemoryGetProcAddress(handle: HMEMORYMODULE, name: *const c_char) -> *mut c_void {
    // SAFETY: the raw API requires a live handle and a readable name.
    let module = unsafe { &*handle.cast::<Module>() };
    let name = if let Ok(ordinal) = u16::try_from(name.addr()) {
        exports::Export::Ordinal(ordinal)
    } else {
        exports::Export::Name(unsafe { CStr::from_ptr(name) })
    };
    match unsafe { module.export(name) } {
        Ok(address) => address,
        Err(error) => {
            unsafe { SetLastError(error) };
            ptr::null_mut()
        }
    }
}

/// Detach, unregister and release an owned module.
///
/// # Safety
/// Handle must be null or an owned live handle, with all calls, callbacks and
/// native references completed. Successful release invalidates the handle.
pub unsafe fn MemoryFreeLibrary(handle: HMEMORYMODULE) {
    if handle.is_null() {
        return;
    }
    // SAFETY: the caller owns this live handle. A failed unregistration keeps
    // the box allocated so the raw caller may retry releasing it.
    unsafe {
        let module = &mut *handle.cast_mut().cast::<Module>();
        if module.release() {
            drop(Box::from_raw(handle.cast_mut().cast::<Module>()));
        }
    }
}

/// Run the entry point of a relocated executable image, or return -1.
///
/// # Safety
/// Handle must be a live module containing trusted executable code. The entry
/// point executes in the current process and may terminate the process.
pub unsafe fn MemoryCallEntryPoint(handle: HMEMORYMODULE) -> i32 {
    unsafe {
        if handle.is_null() {
            return -1;
        }
        let module = &*handle.cast::<Module>();
        module.call_entry_point()
    }
}
