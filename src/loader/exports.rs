// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
use super::{LoadResult, Module};
use std::ffi::{CStr, c_void};
use windows_sys::Win32::{
    Foundation::ERROR_PROC_NOT_FOUND, System::SystemServices::IMAGE_EXPORT_DIRECTORY,
};

pub(super) enum Export<'a> {
    Name(&'a CStr),
    Ordinal(u16),
}

impl Module {
    pub(super) unsafe fn export(&self, name: Export<'_>) -> LoadResult<*mut c_void> {
        // SAFETY: the caller keeps the image and export metadata readable and
        // stable. RVAs are checked before reads; returned addresses borrow the
        // module's lifetime and their types remain the caller's responsibility.
        unsafe {
            let (rva, size) = self.image.directory(0);
            if size == 0 {
                return Err(ERROR_PROC_NOT_FOUND);
            }
            let exports = self
                .image
                .address::<IMAGE_EXPORT_DIRECTORY>(rva, 1)?
                .read_unaligned();
            let index = match name {
                Export::Ordinal(ordinal) => usize::from(ordinal)
                    .checked_sub(exports.Base as usize)
                    .ok_or(ERROR_PROC_NOT_FOUND)?,
                Export::Name(wanted) => {
                    let names = self.image.address::<u32>(
                        exports.AddressOfNames as usize,
                        exports.NumberOfNames as usize,
                    )?;
                    let ordinals = self.image.address::<u16>(
                        exports.AddressOfNameOrdinals as usize,
                        exports.NumberOfNames as usize,
                    )?;
                    let mut found = None;
                    for i in 0..exports.NumberOfNames as usize {
                        if self
                            .image
                            .c_string(names.add(i).read_unaligned() as usize)?
                            == wanted
                        {
                            found = Some(ordinals.add(i).read_unaligned() as usize);
                            break;
                        }
                    }
                    found.ok_or(ERROR_PROC_NOT_FOUND)?
                }
            };
            if index >= exports.NumberOfFunctions as usize {
                return Err(ERROR_PROC_NOT_FOUND);
            }
            let functions = self.image.address::<u32>(
                exports.AddressOfFunctions as usize,
                exports.NumberOfFunctions as usize,
            )?;
            let target = functions.add(index).read_unaligned() as usize;
            if target == 0 {
                return Err(ERROR_PROC_NOT_FOUND);
            }
            Ok(self.image.address::<u8>(target, 1)?.cast())
        }
    }
}
