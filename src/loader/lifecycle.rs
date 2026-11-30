// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
use super::{Entry, LoadResult, Module};
use std::{mem::size_of, ptr::null_mut};
#[cfg(target_pointer_width = "32")]
use windows_sys::Win32::System::SystemServices::IMAGE_TLS_DIRECTORY32 as IMAGE_TLS_DIRECTORY;
#[cfg(target_pointer_width = "64")]
use windows_sys::Win32::System::SystemServices::IMAGE_TLS_DIRECTORY64 as IMAGE_TLS_DIRECTORY;
use windows_sys::Win32::{
    Foundation::{ERROR_DLL_INIT_FAILED, ERROR_NOT_SUPPORTED},
    System::Memory::MEM_RELEASE,
};

impl Module {
    pub(super) unsafe fn call_entry_point(&self) -> i32 {
        // SAFETY: the caller owns a trusted executable image and accepts the
        // entry point's effects. Metadata remains readable for this call.
        unsafe {
            let nt = &*self.image.headers;
            if nt.FileHeader.Characteristics & 0x2000 != 0
                || !self.relocated
                || nt.OptionalHeader.AddressOfEntryPoint == 0
            {
                return -1;
            }
            let entry: unsafe extern "system" fn() -> i32 = std::mem::transmute(
                self.image
                    .base
                    .add(nt.OptionalHeader.AddressOfEntryPoint as usize),
            );
            entry()
        }
    }

    pub(super) unsafe fn initialize(
        &mut self,
        registration_name: Option<&[u16]>,
    ) -> LoadResult<()> {
        // SAFETY: the caller supplies trusted PE initialization code, valid TLS
        // callback metadata and stable storage. Registration precedes callbacks;
        // initialized records only a successful DLL process-attach call.
        unsafe {
            let (tls_rva, _) = self.image.directory(9);
            if tls_rva != 0 {
                let tls = &*self.image.address::<IMAGE_TLS_DIRECTORY>(tls_rva, 1)?;
                if registration_name.is_some()
                    && (tls.StartAddressOfRawData != tls.EndAddressOfRawData
                        || tls.SizeOfZeroFill != 0)
                {
                    return Err(ERROR_NOT_SUPPORTED);
                }
            }
            #[cfg(feature = "module-registration")]
            if let Some(name) = registration_name {
                if (*self.image.headers).FileHeader.Characteristics & 0x2000 == 0 {
                    return Err(ERROR_NOT_SUPPORTED);
                }
                self.registration = Some(crate::registration::register(
                    self.image.base,
                    self.image.headers,
                    name,
                )?);
            }
            if tls_rva != 0 {
                let tls = &*self.image.address::<IMAGE_TLS_DIRECTORY>(tls_rva, 1)?;
                let mut callbacks = tls.AddressOfCallBacks as usize as *const usize;
                if !callbacks.is_null() {
                    for _ in 0..self.image.size / size_of::<usize>() {
                        let callback = callbacks.read_unaligned();
                        if callback == 0 {
                            break;
                        }
                        let callback: Entry = std::mem::transmute(callback);
                        callback(self.image.base.cast(), 1, null_mut());
                        callbacks = callbacks.add(1);
                    }
                }
            }
            let entry = (*self.image.headers).OptionalHeader.AddressOfEntryPoint as usize;
            if entry != 0 && (*self.image.headers).FileHeader.Characteristics & 0x2000 != 0 {
                let entry: Entry = std::mem::transmute(self.image.address::<u8>(entry, 1)?);
                if entry(self.image.base.cast(), 1, null_mut()) == 0 {
                    return Err(ERROR_DLL_INIT_FAILED);
                }
                self.initialized = true;
                #[cfg(feature = "module-registration")]
                if let Some(registration) = self.registration.as_ref() {
                    registration.initialized();
                }
            }
            Ok(())
        }
    }
}

impl Module {
    /// Detach before unregistering; keep all owners alive if unregistration fails.
    pub(super) unsafe fn release(&mut self) -> bool {
        // SAFETY: all foreign calls/references have ended before teardown. Keep
        // registration and dependency owners live until native detach/unlink
        // succeeds, then release dependency references before the image.
        unsafe {
            if self.initialized {
                let entry: Entry = std::mem::transmute(
                    self.image
                        .base
                        .add((*self.image.headers).OptionalHeader.AddressOfEntryPoint as usize),
                );
                entry(self.image.base.cast(), 0, null_mut());
                self.initialized = false;
            }
            #[cfg(feature = "module-registration")]
            if let Some(registration) = self.registration.as_ref() {
                if !registration.unregister() {
                    return false;
                }
                self.registration = None;
            }
            for dependency in self.dependencies.drain(..) {
                (self.callbacks.unload)(dependency, self.callbacks.userdata);
            }
            (self.callbacks.free)(
                self.image.base.cast(),
                0,
                MEM_RELEASE,
                self.callbacks.userdata,
            );
            true
        }
    }

    pub(super) unsafe fn unload(mut self: Box<Self>) {
        if !unsafe { self.release() } {
            // Native loader links still point into Registration and the image.
            // Keep the whole owner alive, including dependencies and names.
            Box::leak(self);
        }
    }
}
