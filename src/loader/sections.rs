// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
use super::{LoadResult, callbacks::Callbacks, image::Image};
use object::endian::LittleEndian as LE;
use windows_sys::Win32::{Foundation::GetLastError, System::Memory::*};

impl Image {
    pub(super) unsafe fn finish_sections(
        &self,
        sections: object::read::coff::SectionTable<'_>,
        page_size: usize,
        callbacks: &Callbacks,
    ) -> LoadResult<()> {
        // SAFETY: loading owns the allocation, headers are readable, and the
        // callbacks obey VirtualFree semantics. Native protection changes occur
        // after copying/imports and before executing the image's trusted code.
        unsafe {
            const DISCARDABLE: u32 = 0x02000000;
            let mut groups: Vec<(usize, usize, u32)> = Vec::new();
            for section in sections.iter() {
                let start = section.virtual_address.get(LE) as usize;
                let size = if section.size_of_raw_data.get(LE) != 0 {
                    section.size_of_raw_data.get(LE) as usize
                } else if section.characteristics.get(LE).0 & 0x40 != 0 {
                    (*self.headers).OptionalHeader.SizeOfInitializedData as usize
                } else if section.characteristics.get(LE).0 & 0x80 != 0 {
                    (*self.headers).OptionalHeader.SizeOfUninitializedData as usize
                } else {
                    0
                };
                self.address::<u8>(start, size)?;
                if let Some((previous, length, flags)) = groups.last_mut() {
                    let aligned = start & !(page_size - 1);
                    if (*previous & !(page_size - 1)) == aligned || *previous + *length > aligned {
                        let discardable = *flags & section.characteristics.get(LE).0 & DISCARDABLE;
                        *flags = (*flags | section.characteristics.get(LE).0) & !DISCARDABLE
                            | discardable;
                        *length = start + size - *previous;
                        continue;
                    }
                }
                groups.push((start, size, section.characteristics.get(LE).0));
            }
            for (index, &(start, size, flags)) in groups.iter().enumerate() {
                if size == 0 {
                    continue;
                }
                let address = self.base.add(start);
                if flags & DISCARDABLE != 0 {
                    if start.is_multiple_of(page_size)
                        && (index + 1 == groups.len()
                            || (*self.headers).OptionalHeader.SectionAlignment as usize
                                == page_size
                            || size.is_multiple_of(page_size))
                    {
                        (callbacks.free)(address.cast(), size, MEM_DECOMMIT, callbacks.userdata);
                    }
                    continue;
                }
                let executable = flags & 0x20000000 != 0;
                let readable = flags & 0x40000000 != 0;
                let writable = flags & 0x80000000 != 0;
                let mut protect = match (executable, readable, writable) {
                    (false, false, false) => PAGE_NOACCESS,
                    (false, false, true) => PAGE_WRITECOPY,
                    (false, true, false) => PAGE_READONLY,
                    (false, true, true) => PAGE_READWRITE,
                    (true, false, false) => PAGE_EXECUTE,
                    (true, false, true) => PAGE_EXECUTE_WRITECOPY,
                    (true, true, false) => PAGE_EXECUTE_READ,
                    (true, true, true) => PAGE_EXECUTE_READWRITE,
                };
                if flags & 0x04000000 != 0 {
                    protect |= PAGE_NOCACHE;
                }
                let mut previous = 0;
                if VirtualProtect(address.cast(), size, protect, &mut previous) == 0 {
                    return Err(GetLastError());
                }
            }
            windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                self.base.cast(),
                self.size,
            );
            Ok(())
        }
    }
}
