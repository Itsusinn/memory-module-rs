#![cfg_attr(not(static_tls), no_std)]
#![allow(non_snake_case)]

use core::{
    ffi::c_void,
    ptr,
    sync::atomic::{AtomicPtr, Ordering},
};

static OWNER: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
#[cfg(static_tls)]
std::thread_local! { static VALUE: std::cell::Cell<i32> = const { std::cell::Cell::new(7) }; }

#[cfg(not(static_tls))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleExW(flags: u32, address: *const u16, module: *mut *mut c_void) -> i32;
}

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(_: *mut c_void, reason: u32, _: *mut c_void) -> i32 {
    if reason == 1 {
        let mut owner = ptr::null_mut();
        unsafe { GetModuleHandleExW(0x4 | 0x2, DllMain as *const u16, &mut owner) };
        OWNER.store(owner, Ordering::Relaxed);
        return i32::from(!cfg!(fail_attach));
    }
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn FixtureOwner() -> *mut c_void {
    OWNER.load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub extern "C" fn FixtureAdd(a: i32, b: i32) -> i32 {
    let sum = a.wrapping_add(b);
    #[cfg(static_tls)]
    return VALUE.with(|v| sum.wrapping_add(v.replace(a)));
    #[cfg(not(static_tls))]
    sum
}
