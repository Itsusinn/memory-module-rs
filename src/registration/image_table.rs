// Adapted from MemoryModulePP, commit 588b48ebc728bb24438d2db71cf2747454593bdb.
// See LICENSE-MIT for the original MIT license.
//! Image-table transactions with native lock and page-protection rollback.
#![deny(unsafe_op_in_unsafe_fn)]
use super::{
    layout::{ImageEntry, ImageTable},
    sync::ImageGuard,
};
use std::{mem::size_of, ptr};
use windows_sys::Win32::{
    Foundation::*,
    System::{
        Memory::{PAGE_READWRITE, VirtualProtect},
        Threading::SRWLOCK,
    },
};

pub(super) struct ImageTableRef {
    table: *mut ImageTable,
    lock: *mut SRWLOCK,
}

impl ImageTableRef {
    pub(super) fn new(table: *mut ImageTable, lock: *mut SRWLOCK) -> Self {
        Self { table, lock }
    }

    // Both methods require a validated table/lock and the loader lock held.
    pub(super) unsafe fn insert(&self, image: ImageEntry) -> Result<(), u32> {
        unsafe { self.change(image.base, Some(image)) }
    }

    pub(super) unsafe fn remove(&self, base: usize) -> Result<(), u32> {
        unsafe { self.change(base, None) }
    }
    unsafe fn change(&self, base: usize, insertion: Option<ImageEntry>) -> Result<(), u32> {
        unsafe {
            let _guard = ImageGuard::acquire(self.lock);
            let insert = insertion.is_some();
            let table = self.table;
            let previous = (*table).count as usize;
            if insert && previous >= (*table).capacity as usize {
                return Err(ERROR_NOT_ENOUGH_MEMORY);
            }
            let mut index = 1;
            while index < previous && (*table).entries[index].base < base {
                index += 1;
            }
            if !insert && (index == previous || (*table).entries[index].base != base) {
                return Err(ERROR_INVALID_DATA);
            }
            let mut protection = 0;
            if VirtualProtect(
                table.cast(),
                size_of::<ImageTable>(),
                PAGE_READWRITE,
                &mut protection,
            ) == 0
            {
                return Err(GetLastError());
            }
            let entries = ptr::addr_of_mut!((*table).entries).cast::<ImageEntry>();
            let item;
            if let Some(insertion) = insertion {
                item = insertion;
                ptr::copy(entries.add(index), entries.add(index + 1), previous - index);
                entries.add(index).write(item);
                (*table).count += 1;
            } else {
                item = entries.add(index).read();
                ptr::copy(
                    entries.add(index + 1),
                    entries.add(index),
                    previous - index - 1,
                );
                (*table).count -= 1;
            }
            (*table).epoch = (*table).epoch.wrapping_add(1);
            let mut ignored = 0;
            if VirtualProtect(
                table.cast(),
                size_of::<ImageTable>(),
                protection,
                &mut ignored,
            ) == 0
            {
                let error = GetLastError();
                if insert {
                    ptr::copy(entries.add(index + 1), entries.add(index), previous - index);
                } else {
                    ptr::copy(
                        entries.add(index),
                        entries.add(index + 1),
                        previous - index - 1,
                    );
                    entries.add(index).write(item);
                }
                (*table).count = previous as u32;
                (*table).epoch = (*table).epoch.wrapping_add(1);
                VirtualProtect(
                    table.cast(),
                    size_of::<ImageTable>(),
                    protection,
                    &mut ignored,
                );
                return Err(error);
            }
            Ok(())
        }
    }
}
