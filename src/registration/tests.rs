// Adapted from MemoryModulePP, commit 588b48ebc728bb24438d2db71cf2747454593bdb.
// See LICENSE-MIT for the original MIT license.
#[cfg(target_arch = "x86")]
use super::image_lock::lock_argument;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use super::image_lock::{call_target, lock_memory, memory_address};
use super::*;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use iced_x86::{Decoder, DecoderOptions};
use windows_sys::Win32::System::Kernel::RTL_BALANCED_NODE as Node;

#[test]
fn native_self_links_survive_repeated_rust_borrows() {
    unsafe extern "system" fn lock(_: u32, _: *mut u32, cookie: *mut usize) -> i32 {
        unsafe { cookie.write(0) };
        0
    }
    unsafe extern "system" fn unlock(_: u32, _: usize) -> i32 {
        0
    }
    unsafe extern "system" fn remove(_: *mut Tree, _: *mut Node) {}
    let registration = Box::new(Registration {
        entry: UnsafeCell::new(unsafe { zeroed() }),
        ddag: UnsafeCell::new(unsafe { zeroed() }),
        tree: null_mut(),
        images: ImageTableRef::new(null_mut(), null_mut()),
        lock,
        unlock,
        remove,
        name: Vec::new(),
        full_name: Vec::new(),
        registered: Cell::new(false),
    });
    unsafe {
        registration.initialize_ddag();
        let native_link = (*registration.ddag.get()).modules.Flink;
        registration.initialized();
        registration.initialized();
        assert_eq!(
            (*native_link).Flink,
            ptr::addr_of_mut!((*registration.ddag.get()).modules)
        );
        assert_ne!((*registration.entry.get()).flags & 0x80000, 0);
        assert_eq!((*registration.ddag.get()).count, 1);
    }
}

#[test]
fn intrusive_lists_preserve_links_through_append_and_removal() {
    let mut head = List {
        Flink: null_mut(),
        Blink: null_mut(),
    };
    let sentinel = ptr::from_mut(&mut head);
    unsafe {
        sentinel.write(List {
            Flink: sentinel,
            Blink: sentinel,
        });
    }
    let mut first = List {
        Flink: null_mut(),
        Blink: null_mut(),
    };
    let mut second = first;
    let first_ptr = ptr::from_mut(&mut first);
    let second_ptr = ptr::from_mut(&mut second);
    unsafe {
        append(sentinel, first_ptr);
        append(sentinel, second_ptr);
        assert_eq!((*sentinel).Flink, first_ptr);
        assert_eq!((*sentinel).Blink, second_ptr);
        assert_eq!((*first_ptr).Flink, second_ptr);
        assert_eq!((*second_ptr).Blink, first_ptr);
        remove(first_ptr);
        assert_eq!((*sentinel).Flink, second_ptr);
        assert_eq!((*second_ptr).Blink, sentinel);
        remove(second_ptr);
        assert_eq!((*sentinel).Flink, sentinel);
        assert_eq!((*sentinel).Blink, sentinel);
    }
}

#[test]
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(
    miri,
    ignore = "iced-x86 needs permissive provenance and Tree Borrows; checked separately"
)]
fn decoded_branches_and_memory_operands_preserve_targets() {
    let code = [
        0xe8, 0xfb, 0xff, 0xff, 0xff, 0x48, 0x8d, 0x05, 0x34, 0x12, 0, 0,
    ];
    let mut decoder = Decoder::with_ip(64, &code, 0x1000, DecoderOptions::NONE);
    assert_eq!(call_target(&decoder.decode()), Some(0x1000));
    assert_eq!(memory_address(&decoder.decode()), Some(0x2240));
    let decoder = Decoder::with_ip(
        32,
        &[0x68, 0x34, 0x12, 0, 0, 0xe8, 0, 0, 0, 0],
        0x1000,
        DecoderOptions::NONE,
    );
    let code: Vec<_> = decoder.into_iter().collect();
    #[cfg(target_arch = "x86")]
    assert_eq!(lock_argument(&code, 1), Some(0x1234));
    assert_eq!(call_target(&code[1]), Some(0x100a));
    let code: Vec<_> = Decoder::with_ip(
        32,
        &[
            0xba, 0x34, 0x12, 0, 0, 0xb8, 17, 0, 0, 0, 0xf0, 0x0f, 0xb1, 0x0a,
        ],
        0x1000,
        DecoderOptions::NONE,
    )
    .into_iter()
    .collect();
    assert_eq!(lock_memory(&code, 2), Some(0x1234));
}
