// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#![deny(unsafe_op_in_unsafe_fn)]

use crate::{MemoryFreeLibrary, MemoryGetProcAddress, MemoryLoadLibrary};
use std::{
    ffi::{CStr, c_void},
    io,
    mem::{size_of, transmute_copy},
    ops::Deref,
    panic::AssertUnwindSafe,
    ptr::NonNull,
};
use windows_sys::Win32::Foundation::ERROR_RESOURCE_NAME_NOT_FOUND;

/// An owned in-memory PE image, unloaded when dropped.
///
/// Input bytes are copied by the loader and may be released after loading.
/// The image is not `Send` or `Sync`: initialization, callbacks and teardown
/// can impose DLL-specific threading requirements.
/// If native unregistration fails, the image is retained to avoid dangling
/// Windows loader references.
///
/// ```compile_fail
/// fn requires_send<T: Send>() {}
/// requires_send::<memory_module::Library>();
/// ```
pub struct Library {
    // Registration is complete before this handle is returned. Shared queries
    // only read image metadata, and teardown requires exclusive ownership.
    handle: AssertUnwindSafe<NonNull<crate::loader::Module>>,
}

/// A numeric or UTF-8 resource identifier. Names are converted to UTF-16.
#[derive(Clone, Copy, Debug)]
pub enum ResourceKey<'a> {
    Id(u16),
    Name(&'a str),
}

/// A typed export borrowed from a live [`Library`].
///
/// Copying the inner function or data pointer does not extend the library's
/// lifetime. They must not be called or dereferenced after it is unloaded.
///
/// ```compile_fail
/// use memory_module::{Library, Symbol};
/// fn escape(library: Library) -> Symbol<'static, unsafe extern "C" fn()> {
///     unsafe { library.get(c"entry").unwrap() }
/// }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Symbol<'library, T: Copy> {
    value: T,
    _library: &'library Library,
}

impl Library {
    /// Load a DLL or EXE without native module registration.
    ///
    /// # Safety
    /// The bytes must contain valid, trusted code for the current process.
    /// Loading runs initialization code; dropping runs termination code.
    /// Their requirements must hold throughout the library's lifetime.
    /// Headers, export/resource metadata and resource data must remain valid,
    /// readable and free of concurrent mutation while queried. All calls,
    /// callbacks, threads and native references must end before the library
    /// is dropped. Do not unload its owning reference through a native handle.
    pub unsafe fn load(bytes: &[u8]) -> io::Result<Self> {
        // SAFETY: the slice supplies readable bytes; the caller establishes
        // the native-code and lifetime requirements above.
        let handle = unsafe { MemoryLoadLibrary(bytes.as_ptr().cast(), bytes.len()) };
        Self::from_handle(handle)
    }

    /// Load a DLL with native module registration before initialization.
    ///
    /// `name` is a stem of 1..=200 ASCII letters, digits, underscores or
    /// hyphens. A unique suffix and `.dll` are appended by the loader.
    ///
    /// # Safety
    /// The requirements of [`Library::load`] apply. Native references do not
    /// keep this Rust owner alive and must be released before it is dropped.
    #[cfg(feature = "module-registration")]
    pub unsafe fn load_registered(bytes: &[u8], name: &str) -> io::Result<Self> {
        crate::names::validate(name.encode_utf16())
            .map_err(|code| io::Error::from_raw_os_error(code as i32))?;
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: name is validated and terminated; bytes is a readable slice.
        // The caller establishes the native-code and lifetime requirements.
        let handle = unsafe {
            crate::MemoryLoadLibraryRegistered(bytes.as_ptr().cast(), bytes.len(), name.as_ptr())
        };
        Self::from_handle(handle)
    }

    fn from_handle(handle: crate::HMEMORYMODULE) -> io::Result<Self> {
        NonNull::new(handle.cast_mut().cast())
            .map(|handle| Self {
                handle: AssertUnwindSafe(handle),
            })
            .ok_or_else(io::Error::last_os_error)
    }

    /// Resolve a named export with a caller-specified pointer type.
    ///
    /// # Safety
    /// `T` must be the export's exact function-pointer or raw data-pointer
    /// type, including ABI and argument/return types, or `*mut c_void` for an
    /// opaque address. Any pointer copied out of the symbol must only be
    /// called or dereferenced while this library is alive. Calling
    /// an export must satisfy its own requirements, including synchronization
    /// and keeping the library alive until asynchronous work has completed.
    pub unsafe fn get<T: Copy>(&self, name: &CStr) -> io::Result<Symbol<'_, T>> {
        // SAFETY: CStr supplies a terminated name and self owns a live module.
        let pointer = unsafe { MemoryGetProcAddress(self.handle.as_ptr().cast(), name.as_ptr()) };
        // SAFETY: the caller supplies the exact pointer type and its lifetime.
        unsafe { self.typed_symbol(pointer) }
    }

    /// Resolve an export by its integer ordinal.
    ///
    /// # Safety
    /// The type, lifetime and calling requirements of [`Library::get`] apply.
    pub unsafe fn get_ordinal<T: Copy>(&self, ordinal: u16) -> io::Result<Symbol<'_, T>> {
        // SAFETY: low pointer values represent ordinals in the raw interface.
        let pointer = unsafe {
            MemoryGetProcAddress(
                self.handle.as_ptr().cast(),
                std::ptr::without_provenance(usize::from(ordinal)),
            )
        };
        // SAFETY: the caller supplies the exact pointer type and its lifetime.
        unsafe { self.typed_symbol(pointer) }
    }

    unsafe fn typed_symbol<T: Copy>(&self, pointer: *mut c_void) -> io::Result<Symbol<'_, T>> {
        if pointer.is_null() {
            return Err(io::Error::last_os_error());
        }
        if size_of::<T>() != size_of::<*mut c_void>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "symbol type must be pointer-sized",
            ));
        }
        Ok(Symbol {
            // SAFETY: sizes match and the caller establishes T's validity.
            value: unsafe { transmute_copy(&pointer) },
            _library: self,
        })
    }

    /// Copy a resource into owned bytes, independent of the library's lifetime.
    ///
    /// A zero language selects the current thread's language. If the requested
    /// language is absent, the first available language is used.
    pub fn resource(
        &self,
        name: ResourceKey<'_>,
        kind: ResourceKey<'_>,
        language: u16,
    ) -> io::Result<Vec<u8>> {
        // SAFETY: self owns the module, and loading requires metadata to remain
        // readable and stable. Keys are Rust values, without encoded pointers.
        unsafe { crate::resources::copy_resource(self.handle.as_ref(), name, kind, language) }
            .map_err(|code| io::Error::from_raw_os_error(code as i32))
    }

    /// Decode a UTF-16 string resource into an owned Rust string.
    ///
    /// Language selection matches [`Library::resource`]. Invalid UTF-16 is an
    /// `InvalidData` error, rather than a lossy or locale-dependent conversion.
    pub fn string(&self, id: u32, language: u16) -> io::Result<String> {
        let (block, slot) = crate::resources::string_table::location(id)
            .map_err(|code| io::Error::from_raw_os_error(code as i32))?;
        let bytes = self.resource(ResourceKey::Id(block), ResourceKey::Id(6), language)?;
        let text = crate::resources::string_table::string_at(&bytes, slot)
            .filter(|text| !text.is_empty())
            .ok_or_else(|| io::Error::from_raw_os_error(ERROR_RESOURCE_NAME_NOT_FOUND as i32))?;
        let wide: Vec<_> = crate::resources::string_table::utf16_units(text).collect();
        String::from_utf16(&wide).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: this is the unique Rust owner. Borrowed symbols cannot be
        // used after this drop; foreign users must obey the load/get contracts.
        // The raw loader retains an image if native unregistration fails.
        unsafe { MemoryFreeLibrary(self.handle.as_ptr().cast()) };
    }
}

impl<T: Copy> Deref for Symbol<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

impl std::fmt::Debug for Library {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Library")
            .field("handle", &*self.handle)
            .finish()
    }
}

#[test]
fn library_and_borrowed_symbols_are_unwind_safe() {
    fn check<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}

    check::<Library>();
    check::<Symbol<'_, *const u8>>();
}
