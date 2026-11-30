// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
use super::{LoadResult, Module};
use windows_sys::Win32::{
    Foundation::ERROR_BAD_EXE_FORMAT, System::SystemServices::IMAGE_BASE_RELOCATION,
};

impl Module {
    pub(super) unsafe fn relocate(&mut self, preferred: usize) -> LoadResult<()> {
        // SAFETY: loading owns the writable image before applying final page
        // protections. Each relocation block and target is bounded before use.
        unsafe {
            let delta = self.image.base.addr().wrapping_sub(preferred);
            if delta == 0 {
                self.relocated = true;
                return Ok(());
            }
            let (start, size) = self.image.directory(5);
            if size == 0 {
                return Ok(());
            }
            self.image.address::<u8>(start, size)?;
            let mut offset = 0;
            while offset < size {
                let block = self
                    .image
                    .address::<IMAGE_BASE_RELOCATION>(start + offset, 1)?
                    .read_unaligned();
                if block.VirtualAddress == 0 {
                    break;
                }
                let length = block.SizeOfBlock as usize;
                if length < 8 || !length.is_multiple_of(2) || length > size - offset {
                    return Err(ERROR_BAD_EXE_FORMAT);
                }
                let entries = self
                    .image
                    .address::<u16>(start + offset + 8, (length - 8) / 2)?;
                for index in 0..(length - 8) / 2 {
                    let item = entries.add(index).read_unaligned();
                    let target = block.VirtualAddress as usize + usize::from(item & 0xfff);
                    match item >> 12 {
                        0 => {}
                        3 => {
                            let pointer = self.image.address::<u32>(target, 1)?;
                            pointer.write_unaligned(
                                pointer.read_unaligned().wrapping_add(delta as u32),
                            );
                        }
                        #[cfg(target_pointer_width = "64")]
                        10 => {
                            let pointer = self.image.address::<u64>(target, 1)?;
                            pointer.write_unaligned(
                                pointer.read_unaligned().wrapping_add(delta as u64),
                            );
                        }
                        _ => {}
                    }
                }
                offset += length;
            }
            self.relocated = true;
            Ok(())
        }
    }
}
