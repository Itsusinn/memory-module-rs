// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
//! Allocate and populate an image; no dependency loading or native execution.
use super::{LoadResult, Module, callbacks::Callbacks, image::Image, pe::PeFile};
use object::endian::LittleEndian as LE;
use std::{
    ffi::c_void,
    ptr::{self, null_mut},
};
use windows_sys::Win32::{
    Foundation::{ERROR_INVALID_DATA, ERROR_OUTOFMEMORY, GetLastError},
    System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE},
};

impl Module {
    pub(super) unsafe fn allocate(
        image: &PeFile<'_>,
        page: usize,
        callbacks: Callbacks,
    ) -> LoadResult<Box<Self>> {
        // SAFETY: custom callbacks obey VirtualAlloc semantics and remain live
        // for the module's lifetime. The image was validated before allocation.
        unsafe {
            let alloc = callbacks.alloc;
            let userdata = callbacks.userdata;
            let aligned = image.mapped_size(page)?;
            let preferred = image.preferred_base;
            let mut base = alloc(
                preferred as *mut c_void,
                aligned,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
                userdata,
            );
            if base.is_null() {
                base = alloc(
                    null_mut(),
                    aligned,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                    userdata,
                );
            }
            if base.is_null() {
                return Err(ERROR_OUTOFMEMORY);
            }
            Ok(Box::new(Module {
                image: Image {
                    headers: base.cast::<u8>().add(image.headers_offset).cast(),
                    base: base.cast(),
                    size: aligned,
                },
                initialized: false,
                relocated: false,
                callbacks,
                dependencies: Vec::new(),
                #[cfg(feature = "module-registration")]
                registration: None,
            }))
        }
    }

    pub(super) unsafe fn copy_image(&mut self, file: &[u8], image: &PeFile<'_>) -> LoadResult<()> {
        // SAFETY: self exclusively owns a committed, writable image. Input
        // slices are borrowed and checked before copying each section.
        unsafe {
            let alloc = self.callbacks.alloc;
            let userdata = self.callbacks.userdata;
            if alloc(
                self.image.base.cast(),
                image.headers_size,
                MEM_COMMIT,
                PAGE_READWRITE,
                userdata,
            )
            .is_null()
            {
                return Err(GetLastError());
            }
            ptr::copy_nonoverlapping(file.as_ptr(), self.image.base, image.headers_size);
            (*self.image.headers).OptionalHeader.ImageBase = self.image.base as usize as _;
            for section in image.sections.iter() {
                let count = section.size_of_raw_data.get(LE) as usize;
                let destination = self.image.address::<u8>(
                    section.virtual_address.get(LE) as usize,
                    count.max(section.virtual_size.get(LE) as usize),
                )?;
                let start = section.pointer_to_raw_data.get(LE) as usize;
                if start > file.len() || count > file.len() - start {
                    return Err(ERROR_INVALID_DATA);
                }
                if count != 0 {
                    if alloc(
                        destination.cast(),
                        count,
                        MEM_COMMIT,
                        PAGE_READWRITE,
                        userdata,
                    )
                    .is_null()
                    {
                        return Err(GetLastError());
                    }
                    ptr::copy_nonoverlapping(file.as_ptr().add(start), destination, count);
                }
            }
            Ok(())
        }
    }
}
