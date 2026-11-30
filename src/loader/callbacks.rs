// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
#![allow(non_snake_case)]
use crate::{
    HCUSTOMMODULE, custom_alloc_fn, custom_free_fn, custom_free_library_fn,
    custom_get_proc_address_fn, custom_load_library_fn,
};
use std::{
    ffi::{c_char, c_void},
    ptr::{self, null_mut},
};
use windows_sys::Win32::{
    Foundation::FreeLibrary,
    System::{
        LibraryLoader::{GetProcAddress, LoadLibraryA},
        Memory::{VirtualAlloc, VirtualFree},
    },
};

pub(super) struct Callbacks {
    pub(super) alloc: custom_alloc_fn,
    pub(super) free: custom_free_fn,
    pub(super) load_library: custom_load_library_fn,
    pub(super) resolve: custom_get_proc_address_fn,
    pub(super) unload: custom_free_library_fn,
    pub(super) userdata: *mut c_void,
}

impl Default for Callbacks {
    fn default() -> Self {
        Self {
            alloc: MemoryDefaultAlloc,
            free: MemoryDefaultFree,
            load_library: MemoryDefaultLoadLibrary,
            resolve: MemoryDefaultGetProcAddress,
            unload: MemoryDefaultFreeLibrary,
            userdata: null_mut(),
        }
    }
}

/// Default VirtualAlloc callback.
///
/// # Safety
/// Address, size and flags must satisfy the VirtualAlloc contract.
pub unsafe fn MemoryDefaultAlloc(
    address: *mut c_void,
    size: usize,
    kind: u32,
    protect: u32,
    _: *mut c_void,
) -> *mut c_void {
    unsafe { VirtualAlloc(address.cast(), size, kind, protect).cast() }
}
/// Default VirtualFree callback.
///
/// # Safety
/// Address, size and flags must satisfy the VirtualFree contract.
pub unsafe fn MemoryDefaultFree(
    address: *mut c_void,
    size: usize,
    kind: u32,
    _: *mut c_void,
) -> i32 {
    unsafe { VirtualFree(address.cast(), size, kind) }
}
/// Default system dependency loader.
///
/// # Safety
/// Name must point to a readable NUL-terminated dependency name.
pub unsafe fn MemoryDefaultLoadLibrary(name: *const c_char, _: *mut c_void) -> HCUSTOMMODULE {
    unsafe { LoadLibraryA(name.cast()).cast() }
}
/// Default system symbol resolver.
///
/// # Safety
/// Module must be live and name must be a valid symbol name or ordinal.
pub unsafe fn MemoryDefaultGetProcAddress(
    module: HCUSTOMMODULE,
    name: *const c_char,
    _: *mut c_void,
) -> *mut c_void {
    unsafe {
        GetProcAddress(module.cast_mut().cast(), name.cast()).map_or(ptr::null_mut(), |function| {
            function as *const () as *mut c_void
        })
    }
}
/// Default system dependency release callback.
///
/// # Safety
/// Module must be an owned reference returned by the system loader.
pub unsafe fn MemoryDefaultFreeLibrary(module: HCUSTOMMODULE, _: *mut c_void) {
    unsafe {
        FreeLibrary(module.cast_mut().cast());
    }
}
