// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
#![allow(non_snake_case)]

use crate::{HMEMORYMODULE, HMEMORYRSRC, loader::Module};
use std::{
    ffi::{CStr, c_char, c_void},
    ptr, slice,
};
use windows_sys::Win32::{
    Foundation::*, Globalization::GetThreadLocale,
    System::Diagnostics::Debug::IMAGE_DIRECTORY_ENTRY_RESOURCE,
};

pub(crate) mod string_table;
mod tree;
use tree::Key;

type ResourceResult<T> = Result<T, u32>;

unsafe extern "C" {
    fn mbstowcs(dest: *mut u16, src: *const c_char, count: usize) -> usize;
    fn towlower(ch: u16) -> u16;
}

impl Key {
    unsafe fn from_ansi(key: *const c_char, missing: u32) -> ResourceResult<Self> {
        if let Ok(id) = u16::try_from(key.addr()) {
            return Ok(Self::Id(id));
        }
        let bytes = unsafe { CStr::from_ptr(key) }.to_bytes();
        if bytes.first() == Some(&b'#') {
            let mut end = ptr::null_mut();
            // Preserve MemoryModule's decimal parsing and conversion to u16.
            let value = unsafe { libc::strtol(key.add(1), &mut end, 10) };
            if unsafe { *end } == 0 {
                return Ok(Self::Id(value as u16));
            }
        }
        let mut wide = Vec::new();
        wide.try_reserve_exact(bytes.len())
            .map_err(|_| ERROR_OUTOFMEMORY)?;
        wide.resize(bytes.len(), 0);
        if !wide.is_empty() {
            let len = unsafe { mbstowcs(wide.as_mut_ptr(), key, wide.len()) };
            if len == usize::MAX {
                return Err(missing);
            }
            wide.truncate(len);
        }
        Ok(Self::Name(wide))
    }
}

unsafe fn find_keys<'a>(
    module: &'a Module,
    name: &Key,
    typ: &Key,
    language: u16,
) -> ResourceResult<tree::ResourceData<'a>> {
    let image = module.image();
    let (rva, size) = unsafe { image.directory(usize::from(IMAGE_DIRECTORY_ENTRY_RESOURCE)) };
    if size == 0 {
        return Err(ERROR_RESOURCE_DATA_NOT_FOUND);
    }
    if size > isize::MAX as usize {
        return Err(ERROR_BAD_EXE_FORMAT);
    }
    // SAFETY: the caller keeps resource metadata readable and stable. The
    // image validates its range, and the borrow cannot outlive the module.
    let bytes = unsafe { slice::from_raw_parts(image.address::<u8>(rva, size)?, size) };
    let language = if language == 0 {
        unsafe { GetThreadLocale() as u16 }
    } else {
        language
    };
    // Preserve the CRT's case folding; the parser itself contains no FFI.
    let data = tree::find(bytes, name, typ, language, |c| unsafe { towlower(c) })?;
    unsafe { image.address::<u8>(data.rva, data.size)? };
    Ok(data)
}

pub(crate) unsafe fn copy_resource(
    module: &Module,
    name: crate::ResourceKey<'_>,
    typ: crate::ResourceKey<'_>,
    language: u16,
) -> ResourceResult<Vec<u8>> {
    let key = |value| match value {
        crate::ResourceKey::Id(id) => Key::Id(id),
        crate::ResourceKey::Name(name) => Key::Name(name.encode_utf16().collect()),
    };
    // SAFETY: Library owns the module; its unsafe constructor requires stable,
    // readable metadata. This entry has been bounded by find_keys.
    unsafe {
        let data = find_keys(module, &key(name), &key(typ), language)?;
        if data.size > isize::MAX as usize {
            return Err(ERROR_BAD_EXE_FORMAT);
        }
        Ok(slice::from_raw_parts(
            module.image().address::<u8>(data.rva, data.size)?,
            data.size,
        )
        .to_vec())
    }
}

/// Find a resource using the current thread's language.
///
/// # Safety
/// The requirements of `MemoryFindResourceEx` apply.
pub unsafe fn MemoryFindResource(
    module: HMEMORYMODULE,
    name: *const c_char,
    typ: *const c_char,
) -> HMEMORYRSRC {
    unsafe { MemoryFindResourceEx(module, name, typ, 0) }
}

/// Find a resource by type, name and language.
///
/// # Safety
/// The module and its resource directory must remain live and readable. Each
/// key must be a numeric resource ID or a NUL-terminated ANSI string.
pub unsafe fn MemoryFindResourceEx(
    module: HMEMORYMODULE,
    name: *const c_char,
    typ: *const c_char,
    language: u16,
) -> HMEMORYRSRC {
    let result = (|| {
        let typ = unsafe { Key::from_ansi(typ, ERROR_RESOURCE_TYPE_NOT_FOUND)? };
        let name = unsafe { Key::from_ansi(name, ERROR_RESOURCE_NAME_NOT_FOUND)? };
        // SAFETY: the raw API requires a live module and readable metadata.
        let data = unsafe { find_keys(&*module.cast::<Module>(), &name, &typ, language)? };
        Ok(data.entry.as_ptr().cast())
    })();
    match result {
        Ok(resource) => resource,
        Err(error) => {
            unsafe { SetLastError(error) };
            ptr::null()
        }
    }
}

/// Return the resource size in bytes.
///
/// # Safety
/// A non-null resource must be a handle from a live module.
pub unsafe fn MemorySizeofResource(_module: HMEMORYMODULE, resource: HMEMORYRSRC) -> u32 {
    if resource.is_null() {
        return 0;
    }
    unsafe { resource.cast::<u32>().add(1).read_unaligned() }
}

/// Return the address of the resource data.
///
/// # Safety
/// A non-null resource must belong to the given live module.
pub unsafe fn MemoryLoadResource(module: HMEMORYMODULE, resource: HMEMORYRSRC) -> *mut c_void {
    if resource.is_null() {
        return ptr::null_mut();
    }
    let rva = unsafe { resource.cast::<u32>().read_unaligned() } as usize;
    let size = unsafe { MemorySizeofResource(module, resource) } as usize;
    match unsafe { (*module.cast::<Module>()).image().address::<u8>(rva, size) } {
        Ok(pointer) => pointer.cast(),
        Err(error) => {
            unsafe { SetLastError(error) };
            ptr::null_mut()
        }
    }
}
