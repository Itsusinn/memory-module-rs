// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#![allow(non_camel_case_types)]

/*! Load DLLs/EXEs from memory on Windows.

Rust implementation of Joachim Bauch's MemoryModule.
*/

use std::ffi::c_void;
use winapi::shared::basetsd::SIZE_T;
use winapi::shared::minwindef::{BOOL, DWORD, FARPROC, LPVOID};
use winapi::shared::ntdef::LPCSTR;

mod loader;
#[cfg(all(
    feature = "module-registration",
    not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_env = "msvc"
    ))
))]
compile_error!("module-registration requires x86_64 or aarch64 Windows MSVC");
#[cfg(all(
    feature = "module-registration",
    any(target_arch = "x86_64", target_arch = "aarch64"),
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

pub type custom_alloc_fn = unsafe fn(LPVOID, SIZE_T, DWORD, DWORD, *mut c_void) -> LPVOID;
pub type custom_free_fn = unsafe fn(LPVOID, SIZE_T, DWORD, *mut c_void) -> BOOL;
pub type custom_load_library_fn = unsafe fn(LPCSTR, *mut c_void) -> HCUSTOMMODULE;
pub type custom_get_proc_address_fn = unsafe fn(HCUSTOMMODULE, LPCSTR, *mut c_void) -> FARPROC;
pub type custom_free_library_fn = unsafe fn(HCUSTOMMODULE, *mut c_void);
