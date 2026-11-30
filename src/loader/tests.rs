// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
use super::*;
use std::mem::zeroed;
use windows_sys::Win32::Foundation::ERROR_BAD_EXE_FORMAT;

fn module_in(memory: &mut [u64]) -> Module {
    let base = memory.as_mut_ptr().cast::<u8>();
    let headers = base.cast::<IMAGE_NT_HEADERS>();
    unsafe {
        headers.write(zeroed());
    }
    Module {
        image: Image {
            headers,
            base,
            size: std::mem::size_of_val(memory),
        },
        initialized: false,
        relocated: false,
        callbacks: Callbacks::default(),
        dependencies: Vec::new(),
        #[cfg(feature = "module-registration")]
        registration: None,
    }
}

#[test]
fn image_ranges_reject_overflow_and_out_of_bounds_access() {
    let mut memory = vec![0u64; 512];
    let module = module_in(&mut memory);
    unsafe {
        assert!(
            module
                .image
                .address::<u64>(module.image.size - 8, 1)
                .is_ok()
        );
        assert!(
            module
                .image
                .address::<u64>(module.image.size - 7, 1)
                .is_err()
        );
        assert!(module.image.address::<u64>(0, usize::MAX).is_err());
        assert!(module.image.address::<u8>(usize::MAX, 1).is_err());
    }
}

#[test]
fn relocation_patches_only_the_selected_target() {
    let mut memory = vec![0u64; 512];
    let mut module = module_in(&mut memory);
    unsafe {
        (*module.image.headers).OptionalHeader.DataDirectory[5].VirtualAddress = 0x200;
        (*module.image.headers).OptionalHeader.DataDirectory[5].Size = 12;
        module.image.address::<u32>(0x200, 1).unwrap().write(0x400);
        module.image.address::<u32>(0x204, 1).unwrap().write(12);
        let kind = if cfg!(target_pointer_width = "64") {
            10
        } else {
            3
        };
        module
            .image
            .address::<u16>(0x208, 1)
            .unwrap()
            .write((kind << 12) | 8);
        module.image.address::<usize>(0x408, 1).unwrap().write(17);
        module.image.address::<usize>(0x410, 1).unwrap().write(23);
        let preferred = module.image.base.addr().wrapping_sub(0x10000);
        module.relocate(preferred).unwrap();
        assert!(module.relocated);
        assert_eq!(
            module.image.address::<usize>(0x408, 1).unwrap().read(),
            0x10011
        );
        assert_eq!(module.image.address::<usize>(0x410, 1).unwrap().read(), 23);
        module.image.address::<u32>(0x204, 1).unwrap().write(7);
        assert_eq!(module.relocate(preferred), Err(ERROR_BAD_EXE_FORMAT));
    }
}

#[test]
fn export_names_do_not_borrow_uninitialized_image_tail() {
    // Model readable export metadata followed by memory that cannot be read as
    // bytes. Miri rejects scans that read into this uninitialized tail.
    let mut memory = vec![std::mem::MaybeUninit::<u8>::uninit(); 4096];
    for (slot, byte) in memory.iter_mut().zip(b"export\0") {
        slot.write(*byte);
    }
    let image = Image {
        headers: std::ptr::null_mut(),
        base: memory.as_mut_ptr().cast(),
        size: memory.len(),
    };
    // SAFETY: only the terminated string is readable; the image stays alive.
    assert_eq!(unsafe { image.c_string(0) }.unwrap(), c"export");

    let mut unterminated = *b"abc";
    let image = Image {
        headers: std::ptr::null_mut(),
        base: unterminated.as_mut_ptr(),
        size: unterminated.len(),
    };
    assert_eq!(unsafe { image.c_string(0) }, Err(ERROR_BAD_EXE_FORMAT));
    assert_eq!(unsafe { image.c_string(3) }, Err(ERROR_BAD_EXE_FORMAT));
}

#[test]
fn cleanup_releases_dependencies_before_the_image() {
    unsafe fn unload(handle: crate::HCUSTOMMODULE, data: *mut c_void) {
        // SAFETY: this test supplies a live Vec for every callback invocation.
        unsafe { (*data.cast::<Vec<usize>>()).push(handle.addr()) };
    }
    unsafe fn free(_: *mut c_void, size: usize, kind: u32, data: *mut c_void) -> i32 {
        assert_eq!(size, 0);
        assert_eq!(kind, windows_sys::Win32::System::Memory::MEM_RELEASE);
        unsafe { (*data.cast::<Vec<usize>>()).push(0) };
        1
    }
    let mut memory = vec![0u64; 512];
    let mut module = module_in(&mut memory);
    let mut events = Vec::<usize>::new();
    module.callbacks.unload = unload;
    module.callbacks.free = free;
    module.callbacks.userdata = std::ptr::from_mut(&mut events).cast();
    module.dependencies = vec![
        std::ptr::without_provenance(1),
        std::ptr::without_provenance(2),
    ];
    assert!(unsafe { module.release() });
    assert_eq!(events, [1, 2, 0]);
    assert!(module.dependencies.is_empty());
}
