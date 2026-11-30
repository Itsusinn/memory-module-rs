// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
use super::{LoadResult, Module};
use std::mem::size_of;
use windows_sys::Win32::{
    Foundation::{ERROR_MOD_NOT_FOUND, ERROR_OUTOFMEMORY, ERROR_PROC_NOT_FOUND},
    System::SystemServices::IMAGE_IMPORT_DESCRIPTOR,
};

impl Module {
    pub(super) unsafe fn imports(&mut self) -> LoadResult<()> {
        // SAFETY: loading owns the writable image before initialization. PE
        // metadata is trusted and every RVA is bounded before dereferencing;
        // callbacks obey the load contract. Track dependencies before resolving
        // symbols so the common error path can release partial imports.
        unsafe {
            let (start, size) = self.image.directory(1);
            if size == 0 {
                return Ok(());
            }
            let mut offset = start;
            loop {
                let descriptor = self
                    .image
                    .address::<IMAGE_IMPORT_DESCRIPTOR>(offset, 1)?
                    .read_unaligned();
                if descriptor.Name == 0 {
                    break;
                }
                let name = self.image.c_string(descriptor.Name as usize)?;
                let handle = (self.callbacks.load_library)(name.as_ptr(), self.callbacks.userdata);
                if handle.is_null() {
                    return Err(ERROR_MOD_NOT_FOUND);
                }
                if self.dependencies.try_reserve(1).is_err() {
                    (self.callbacks.unload)(handle, self.callbacks.userdata);
                    return Err(ERROR_OUTOFMEMORY);
                }
                self.dependencies.push(handle);
                let original = descriptor.Anonymous.OriginalFirstThunk;
                let thunk = if original == 0 {
                    descriptor.FirstThunk
                } else {
                    original
                } as usize;
                let mut index = 0;
                loop {
                    let value = self
                        .image
                        .address::<usize>(thunk + index, 1)?
                        .read_unaligned();
                    if value == 0 {
                        break;
                    }
                    let ordinal_flag = 1usize << (usize::BITS - 1);
                    let symbol = if value & ordinal_flag != 0 {
                        (value & 0xffff) as *const i8
                    } else {
                        self.image.c_string(value + 2)?.as_ptr()
                    };
                    let address = (self.callbacks.resolve)(handle, symbol, self.callbacks.userdata);
                    if address.is_null() {
                        return Err(ERROR_PROC_NOT_FOUND);
                    }
                    self.image
                        .address::<usize>(descriptor.FirstThunk as usize + index, 1)?
                        .write_unaligned(address as usize);
                    index += size_of::<usize>();
                }
                offset += size_of::<IMAGE_IMPORT_DESCRIPTOR>();
            }
            Ok(())
        }
    }
}
