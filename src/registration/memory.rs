// Adapted from MemoryModulePP, commit 588b48ebc728bb24438d2db71cf2747454593bdb.
// See LICENSE-MIT for the original MIT license.
//! Fault-tolerant process reads restricted to audited native value types.
#![deny(unsafe_op_in_unsafe_fn)]
use super::{IMAGE_NT_HEADERS, layout::*};
use std::{
    ffi::c_void,
    mem::{MaybeUninit, size_of, size_of_val},
};
use windows_sys::Win32::System::{
    Diagnostics::Debug::{IMAGE_SECTION_HEADER, ReadProcessMemory},
    Kernel::{LIST_ENTRY, RTL_BALANCED_NODE},
    Threading::GetCurrentProcess,
};

/// Values that may be initialized from arbitrary process bytes.
///
/// # Safety
/// Every initialized bit pattern must be valid. In particular, no references,
/// bools, enums with invalid discriminants, or ownership-bearing fields are
/// allowed. Padding is permitted because values are only read, never exposed
/// as a byte slice. Pointer fields are inspected without being dereferenced.
pub(super) unsafe trait ProcessValue: Copy {}

macro_rules! process_values {
    ($($ty:ty),* $(,)?) => {$(
        // SAFETY: these layouts contain only integers, raw pointers, unions of
        // those fields and arrays of audited values, with no validity niches.
        unsafe impl ProcessValue for $ty {}
    )*};
}
process_values!(
    u8,
    u16,
    u32,
    usize,
    LIST_ENTRY,
    RTL_BALANCED_NODE,
    IMAGE_NT_HEADERS,
    IMAGE_SECTION_HEADER,
    Tree,
    LdrEntry,
    ImageEntry,
    ImageTable
);
#[cfg(target_arch = "x86_64")]
process_values!(RuntimeFunction);
// SAFETY: each element accepts every bit pattern, independently of the others.
unsafe impl<T: ProcessValue, const N: usize> ProcessValue for [T; N] {}

/// Copy into a writable buffer without dereferencing an untrusted source.
unsafe fn copy(address: usize, output: *mut c_void, size: usize) -> Option<()> {
    let mut count = 0;
    // SAFETY: callers provide size writable bytes; the Windows API validates
    // the source pages. A short read is rejected before interpreting a value.
    let result =
        unsafe { ReadProcessMemory(GetCurrentProcess(), address as _, output, size, &mut count) };
    (result != 0 && count == size).then_some(())
}

pub(super) fn read<T: ProcessValue>(address: usize) -> Option<T> {
    let mut output = MaybeUninit::<T>::uninit();
    // SAFETY: the complete output is initialized only after a successful exact
    // read. ProcessValue establishes validity for every copied byte pattern.
    unsafe {
        copy(address, output.as_mut_ptr().cast(), size_of::<T>())?;
        Some(output.assume_init())
    }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;

    #[test]
    fn process_reads_copy_values_and_reject_unreadable_candidates() {
        let input = [u32::MAX, 0, 17];
        assert_eq!(read::<[u32; 3]>(input.as_ptr().addr()), Some(input));
        let mut output = [0u32; 3];
        assert_eq!(read_slice(input.as_ptr().addr(), &mut output), Some(()));
        assert_eq!(output, input);
        assert_eq!(read::<u32>(0), None);
        assert_eq!(read_slice(0, &mut output), None);
    }
}

pub(super) fn read_slice<T: ProcessValue>(address: usize, output: &mut [T]) -> Option<()> {
    // SAFETY: the slice is writable and all partial or complete byte patterns
    // are valid T values, including when Windows reports a short read.
    unsafe { copy(address, output.as_mut_ptr().cast(), size_of_val(output)) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(super) fn read_bytes(address: usize, length: usize) -> Option<Vec<u8>> {
    let mut bytes = vec![0; length];
    read_slice(address, &mut bytes)?;
    Some(bytes)
}

pub(super) fn inside(address: usize, base: usize, size: usize, needed: usize) -> bool {
    address >= base && needed <= size && address - base <= size - needed
}
