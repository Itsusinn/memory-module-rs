// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#![allow(non_camel_case_types)]
#![deny(unsafe_op_in_unsafe_fn)]

/*! Load DLLs/EXEs from memory on Windows.

Rust implementation of Joachim Bauch's MemoryModule.
*/

use std::ffi::{c_char, c_void};
use windows_sys::core::BOOL;

mod library;
pub use library::{Library, ResourceKey, Symbol};
mod loader;
#[cfg(feature = "module-registration")]
mod names;
#[cfg(all(
    feature = "module-registration",
    not(all(
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"),
        target_env = "msvc"
    ))
))]
compile_error!("module-registration requires x86, x86_64 or aarch64 Windows MSVC");
#[cfg(all(
    feature = "module-registration",
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"),
    target_env = "msvc"
))]
mod registration;
#[cfg(feature = "module-registration")]
pub use loader::MemoryLoadLibraryRegistered;
pub use loader::{
    MemoryCallEntryPoint, MemoryDefaultAlloc, MemoryDefaultFree, MemoryDefaultFreeLibrary,
    MemoryDefaultGetProcAddress, MemoryDefaultLoadLibrary, MemoryFreeLibrary, MemoryGetProcAddress,
    MemoryLoadLibrary, MemoryLoadLibraryEx,
};
mod resources;
mod strings;
pub use resources::{
    MemoryFindResource, MemoryFindResourceEx, MemoryLoadResource, MemorySizeofResource,
};
pub use strings::{MemoryLoadString, MemoryLoadStringEx};

pub type HMEMORYMODULE = *const c_void;

pub type HMEMORYRSRC = *const c_void;
pub type HCUSTOMMODULE = *const c_void;

pub type custom_alloc_fn = unsafe fn(*mut c_void, usize, u32, u32, *mut c_void) -> *mut c_void;
pub type custom_free_fn = unsafe fn(*mut c_void, usize, u32, *mut c_void) -> BOOL;
pub type custom_load_library_fn = unsafe fn(*const c_char, *mut c_void) -> HCUSTOMMODULE;
pub type custom_get_proc_address_fn =
    unsafe fn(HCUSTOMMODULE, *const c_char, *mut c_void) -> *mut c_void;
pub type custom_free_library_fn = unsafe fn(HCUSTOMMODULE, *mut c_void);

/// Low-level compatibility API with raw handles and custom callbacks.
/// Prefer [`Library`] for owned modules and lifetime-bound symbols.
pub mod raw {
    #[cfg(feature = "module-registration")]
    pub use crate::MemoryLoadLibraryRegistered;
    pub use crate::{
        HCUSTOMMODULE, HMEMORYMODULE, HMEMORYRSRC, MemoryCallEntryPoint, MemoryDefaultAlloc,
        MemoryDefaultFree, MemoryDefaultFreeLibrary, MemoryDefaultGetProcAddress,
        MemoryDefaultLoadLibrary, MemoryFindResource, MemoryFindResourceEx, MemoryFreeLibrary,
        MemoryGetProcAddress, MemoryLoadLibrary, MemoryLoadLibraryEx, MemoryLoadResource,
        MemoryLoadString, MemoryLoadStringEx, MemorySizeofResource, custom_alloc_fn,
        custom_free_fn, custom_free_library_fn, custom_get_proc_address_fn, custom_load_library_fn,
    };
}
