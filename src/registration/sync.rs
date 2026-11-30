// Adapted from MemoryModulePP, commit 588b48ebc728bb24438d2db71cf2747454593bdb.
// See LICENSE-MIT for the original MIT license.
//! Native locks released on every Rust exit path.
#![deny(unsafe_op_in_unsafe_fn)]
use super::layout::{LockLoader, UnlockLoader};
use windows_sys::Win32::{
    Foundation::ERROR_LOCK_FAILED,
    System::Threading::{AcquireSRWLockExclusive, ReleaseSRWLockExclusive, SRWLOCK},
};
pub(super) struct LoaderGuard {
    unlock: UnlockLoader,
    cookie: usize,
}
impl LoaderGuard {
    pub(super) unsafe fn acquire(lock: LockLoader, unlock: UnlockLoader) -> Result<Self, u32> {
        // SAFETY: validated native functions share the loader-lock ABI. The
        // successful cookie is retained until Drop releases this acquisition.
        unsafe {
            let mut disposition = 0;
            let mut cookie = 0;
            if lock(0, &mut disposition, &mut cookie) < 0 {
                return Err(ERROR_LOCK_FAILED);
            }
            Ok(Self { unlock, cookie })
        }
    }
}
impl Drop for LoaderGuard {
    fn drop(&mut self) {
        // SAFETY: this guard uniquely owns the matching successful acquisition.
        unsafe {
            (self.unlock)(0, self.cookie);
        }
    }
}

pub(super) struct ImageGuard {
    lock: *mut SRWLOCK,
}

impl ImageGuard {
    /// The lock must be live and must not be acquired recursively. Keep it
    /// valid until the returned guard is dropped, on the same thread.
    pub(super) unsafe fn acquire(lock: *mut SRWLOCK) -> Self {
        // SAFETY: the caller establishes the native lock's lifetime.
        unsafe { AcquireSRWLockExclusive(lock) };
        Self { lock }
    }
}

impl Drop for ImageGuard {
    fn drop(&mut self) {
        // SAFETY: acquire succeeded and the guard owns this acquisition.
        unsafe { ReleaseSRWLockExclusive(self.lock) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn loader_guard_unlocks_on_early_error() {
        static UNLOCKS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "system" fn lock(_: u32, _: *mut u32, cookie: *mut usize) -> i32 {
            unsafe { cookie.write(17) };
            0
        }
        unsafe extern "system" fn unlock(_: u32, cookie: usize) -> i32 {
            assert_eq!(cookie, 17);
            UNLOCKS.fetch_add(1, Ordering::SeqCst);
            0
        }
        fn fail() -> Result<(), u32> {
            let _guard = unsafe { LoaderGuard::acquire(lock, unlock)? };
            Err(ERROR_LOCK_FAILED)
        }
        assert_eq!(fail(), Err(ERROR_LOCK_FAILED));
        assert_eq!(UNLOCKS.load(Ordering::SeqCst), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "SRW locks require native Windows APIs")]
    fn image_guard_releases_the_native_lock() {
        use windows_sys::Win32::System::Threading::TryAcquireSRWLockExclusive;
        let mut lock = SRWLOCK {
            Ptr: std::ptr::null_mut(),
        };
        unsafe {
            {
                let _guard = ImageGuard::acquire(&mut lock);
                assert!(!TryAcquireSRWLockExclusive(&mut lock));
            }
            assert!(TryAcquireSRWLockExclusive(&mut lock));
            ReleaseSRWLockExclusive(&mut lock);
        }
    }
}
