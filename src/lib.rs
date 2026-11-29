// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#![allow(non_camel_case_types)]

/*! Load DLLs/EXEs from memory on Windows.

This crate declares a library interface to https://github.com/fancycode/MemoryModule.

The initial developer of the original code is Joachim Bauch. See the copyright
in the vendored .c/.h files for a more detailed copyright notice.
*/

use std::ffi::c_void;
use winapi::shared::basetsd::SIZE_T;
use winapi::shared::minwindef::{BOOL, DWORD, FARPROC, LPVOID, WORD};
use winapi::shared::ntdef::LPCSTR;

mod loader;
#[cfg(all(
    feature = "module-registration",
    not(all(target_arch = "x86_64", target_env = "msvc"))
))]
compile_error!("module-registration requires x86_64-pc-windows-msvc");
#[cfg(all(
    feature = "module-registration",
    target_arch = "x86_64",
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
mod strings;
pub use strings::{MemoryLoadString, MemoryLoadStringEx};

pub type HMEMORYMODULE = *const c_void;

pub type HMEMORYRSRC = *const c_void;
pub type HCUSTOMMODULE = *const c_void;

pub type custom_alloc_fn = extern "C" fn(LPVOID, SIZE_T, DWORD, DWORD, *mut c_void) -> LPVOID;
pub type custom_free_fn = extern "C" fn(LPVOID, SIZE_T, DWORD, *mut c_void) -> BOOL;
pub type custom_load_library_fn = extern "C" fn(LPCSTR, *mut c_void) -> HCUSTOMMODULE;
pub type custom_get_proc_address_fn = extern "C" fn(HCUSTOMMODULE, LPCSTR, *mut c_void) -> FARPROC;
pub type custom_free_library_fn = extern "C" fn(HCUSTOMMODULE, *mut c_void);

unsafe extern "C" {
    /// Find the location of a resource with the specified type and name.
    pub fn MemoryFindResource(module: HMEMORYMODULE, name: LPCSTR, typ: LPCSTR) -> HMEMORYRSRC;

    /// Find the location of a resource with the specified type, name and language.
    pub fn MemoryFindResourceEx(
        module: HMEMORYMODULE,
        name: LPCSTR,
        typ: LPCSTR,
        language: WORD,
    ) -> HMEMORYRSRC;

    /// Get the size of the resource in bytes.
    pub fn MemorySizeofResource(module: HMEMORYMODULE, resource: HMEMORYRSRC) -> DWORD;

    /// Get a pointer to the contents of the resource.
    pub fn MemoryLoadResource(module: HMEMORYMODULE, resource: HMEMORYRSRC) -> LPVOID;

}
