// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
//! Loading pipeline and ownership of a mapped module.
#![deny(unsafe_op_in_unsafe_fn)]

use crate::HCUSTOMMODULE;
use std::ffi::c_void;
#[cfg(target_pointer_width = "32")]
use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_NT_HEADERS32 as IMAGE_NT_HEADERS;
#[cfg(target_pointer_width = "64")]
use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_NT_HEADERS64 as IMAGE_NT_HEADERS;
use windows_sys::Win32::System::SystemInformation::{GetNativeSystemInfo, SYSTEM_INFO};

type LoadResult<T> = Result<T, u32>;
type Entry = unsafe extern "system" fn(*mut c_void, u32, *mut c_void) -> i32;

mod api;
mod callbacks;
mod exports;
mod image;
mod imports;
mod lifecycle;
mod mapping;
mod pe;
mod relocations;
mod sections;

pub use api::*;
use callbacks::Callbacks;
pub use callbacks::{
    MemoryDefaultAlloc, MemoryDefaultFree, MemoryDefaultFreeLibrary, MemoryDefaultGetProcAddress,
    MemoryDefaultLoadLibrary,
};
use image::Image;

pub(crate) struct Module {
    image: Image,
    initialized: bool,
    relocated: bool,
    callbacks: Callbacks,
    dependencies: Vec<HCUSTOMMODULE>,
    #[cfg(feature = "module-registration")]
    registration: Option<Box<crate::registration::Registration>>,
}

impl Module {
    pub(crate) fn image(&self) -> &Image {
        &self.image
    }
}

unsafe fn load(file: &[u8], callbacks: Callbacks, name: Option<&[u16]>) -> LoadResult<Box<Module>> {
    let image = pe::PeFile::parse(file)?;
    // SAFETY: SYSTEM_INFO is a native output structure, initialized before use.
    let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    unsafe { GetNativeSystemInfo(&mut info) };
    let page = info.dwPageSize as usize;
    // SAFETY: validated metadata and caller-provided callbacks establish the
    // allocation contract. Keep the owner in Rust through every fallible phase.
    let mut module = unsafe { Module::allocate(&image, page, callbacks)? };
    let result = (|| unsafe {
        module.copy_image(file, &image)?;
        module.relocate(image.preferred_base)?;
        module.imports()?;
        module
            .image
            .finish_sections(image.sections, page, &module.callbacks)?;
        module.initialize(name)
    })();
    if let Err(error) = result {
        unsafe { module.unload() };
        return Err(error);
    }
    Ok(module)
}

#[cfg(test)]
mod tests;
