// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
#![allow(non_snake_case)]

use crate::{HMEMORYMODULE, HMEMORYRSRC, loader::Module};
use std::{
    cmp::Ordering,
    ffi::{CStr, c_char, c_void},
    ptr, slice,
};
use windows_sys::Win32::{
    Foundation::*, Globalization::GetThreadLocale,
    System::Diagnostics::Debug::IMAGE_DIRECTORY_ENTRY_RESOURCE,
};

const FLAG: u32 = 1 << 31; // Named entry or subdirectory, depending on the field.
const DATA_ENTRY_SIZE: usize = 16;
type ResourceResult<T> = Result<T, u32>;

unsafe extern "C" {
    fn mbstowcs(dest: *mut u16, src: *const c_char, count: usize) -> usize;
    fn towlower(ch: u16) -> u16;
}

enum Key {
    Id(u16),
    Name(Vec<u16>),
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

fn field<const N: usize>(bytes: &[u8], offset: usize) -> ResourceResult<[u8; N]> {
    bytes
        .get(offset..)
        .and_then(|tail| tail.first_chunk())
        .copied()
        .ok_or(ERROR_BAD_EXE_FORMAT)
}

fn compare_name(tree: &[u8], offset: usize, key: &[u16]) -> ResourceResult<Ordering> {
    let name = tree.get(offset..).ok_or(ERROR_BAD_EXE_FORMAT)?;
    let len = usize::from(u16::from_le_bytes(field(name, 0)?));
    let units = name.get(2..2 + len * 2).ok_or(ERROR_BAD_EXE_FORMAT)?;
    for (&left, right) in key.iter().zip(units.as_chunks::<2>().0) {
        let right = u16::from_le_bytes(*right);
        if left != right {
            // Match the CRT's case-insensitive resource-name ordering.
            let order = unsafe { towlower(left).cmp(&towlower(right)) };
            if order != Ordering::Equal {
                return Ok(order);
            }
        }
    }
    Ok(key.len().cmp(&len))
}

fn lookup(tree: &[u8], offset: usize, key: &Key, missing: u32) -> ResourceResult<u32> {
    let dir = tree.get(offset..).ok_or(ERROR_BAD_EXE_FORMAT)?;
    let named = usize::from(u16::from_le_bytes(field(dir, 12)?));
    let ids = usize::from(u16::from_le_bytes(field(dir, 14)?));
    let bytes = dir
        .get(16..16 + (named + ids) * 8)
        .ok_or(ERROR_BAD_EXE_FORMAT)?;
    let (names, numbers) = bytes.as_chunks::<8>().0.split_at(named);
    let entries = match key {
        Key::Id(_) => numbers,
        Key::Name(_) => names,
    };
    let mut search = entries;
    while !search.is_empty() {
        let mid = search.len() / 2;
        let value = u32::from_le_bytes(field(&search[mid], 0)?);
        let order = match key {
            Key::Id(id) if value & FLAG == 0 => u32::from(*id).cmp(&value),
            Key::Name(name) if value & FLAG != 0 => {
                compare_name(tree, (value & !FLAG) as usize, name)?
            }
            _ => return Err(ERROR_BAD_EXE_FORMAT),
        };
        match order {
            Ordering::Less => search = &search[..mid],
            Ordering::Greater => search = &search[mid + 1..],
            Ordering::Equal => return Ok(u32::from_le_bytes(field(&search[mid], 4)?)),
        }
    }
    // A missing language falls back to the first available language ID.
    if missing == ERROR_RESOURCE_LANG_NOT_FOUND
        && let Some(first) = numbers.first()
    {
        return Ok(u32::from_le_bytes(field(first, 4)?));
    }
    Err(missing)
}

fn subdirectory(value: u32) -> ResourceResult<usize> {
    if value & FLAG == 0 {
        return Err(ERROR_BAD_EXE_FORMAT);
    }
    Ok((value & !FLAG) as usize)
}

unsafe fn find(
    module: &Module,
    name: *const c_char,
    typ: *const c_char,
    language: u16,
) -> ResourceResult<HMEMORYRSRC> {
    let typ = unsafe { Key::from_ansi(typ, ERROR_RESOURCE_TYPE_NOT_FOUND)? };
    let name = unsafe { Key::from_ansi(name, ERROR_RESOURCE_NAME_NOT_FOUND)? };
    unsafe { find_keys(module, &name, &typ, language) }
}

unsafe fn find_keys(
    module: &Module,
    name: &Key,
    typ: &Key,
    language: u16,
) -> ResourceResult<HMEMORYRSRC> {
    let (rva, size) = unsafe { module.directory(usize::from(IMAGE_DIRECTORY_ENTRY_RESOURCE)) };
    if size == 0 {
        return Err(ERROR_RESOURCE_DATA_NOT_FOUND);
    }
    if size > isize::MAX as usize {
        return Err(ERROR_BAD_EXE_FORMAT);
    }
    let tree = unsafe { slice::from_raw_parts(module.address::<u8>(rva, size)?, size) };
    let types = subdirectory(lookup(tree, 0, typ, ERROR_RESOURCE_TYPE_NOT_FOUND)?)?;
    let languages = subdirectory(lookup(tree, types, name, ERROR_RESOURCE_NAME_NOT_FOUND)?)?;
    let language = if language == 0 {
        unsafe { GetThreadLocale() as u16 }
    } else {
        language
    };
    let data = lookup(
        tree,
        languages,
        &Key::Id(language),
        ERROR_RESOURCE_LANG_NOT_FOUND,
    )?;
    if data & FLAG != 0 {
        return Err(ERROR_BAD_EXE_FORMAT);
    }
    let entry = tree
        .get(data as usize..)
        .and_then(|s| s.first_chunk::<DATA_ENTRY_SIZE>())
        .ok_or(ERROR_BAD_EXE_FORMAT)?;
    let address = u32::from_le_bytes(field(entry, 0)?) as usize;
    let length = u32::from_le_bytes(field(entry, 4)?) as usize;
    unsafe { module.address::<u8>(address, length)? };
    Ok(entry.as_ptr().cast())
}

pub(crate) unsafe fn copy_resource(
    module: HMEMORYMODULE,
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
        let module = &*module.cast::<Module>();
        let resource = find_keys(module, &key(name), &key(typ), language)?;
        let rva = resource.cast::<u32>().read_unaligned() as usize;
        let length = resource.cast::<u32>().add(1).read_unaligned() as usize;
        if length > isize::MAX as usize {
            return Err(ERROR_BAD_EXE_FORMAT);
        }
        Ok(slice::from_raw_parts(module.address::<u8>(rva, length)?, length).to_vec())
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
    match unsafe { find(&*module.cast::<Module>(), name, typ, language) } {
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
    match unsafe { (*module.cast::<Module>()).address::<u8>(rva, size) } {
        Ok(pointer) => pointer.cast(),
        Err(error) => {
            unsafe { SetLastError(error) };
            ptr::null_mut()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_checks_entry_counts_and_language_fallback() {
        let mut tree = [0; 32];
        tree[14] = 2;
        tree[16..20].copy_from_slice(&0x0409u32.to_le_bytes());
        tree[20] = 40;
        tree[24..28].copy_from_slice(&0x040cu32.to_le_bytes());
        tree[28] = 60;
        let language =
            |tree: &[u8], id| lookup(tree, 0, &Key::Id(id), ERROR_RESOURCE_LANG_NOT_FOUND);
        assert_eq!(language(&tree, 0x040c), Ok(60));
        assert_eq!(language(&tree, 1), Ok(40));
        assert_eq!(language(&tree[..31], 1), Err(ERROR_BAD_EXE_FORMAT));
        assert_eq!(language(&tree[..14], 1), Err(ERROR_BAD_EXE_FORMAT));
        tree[14] = 0;
        assert_eq!(language(&tree, 1), Err(ERROR_RESOURCE_LANG_NOT_FOUND));
    }

    #[test]
    fn named_entries_check_length_and_directory_flags() {
        let mut tree = [0; 28];
        tree[12] = 1;
        tree[16..20].copy_from_slice(&(FLAG | 24).to_le_bytes());
        tree[20..24].copy_from_slice(&(FLAG | 32).to_le_bytes());
        tree[24..].copy_from_slice(&[1, 0, b'a', 0]);
        let name = Key::Name(vec![u16::from(b'a')]);
        let find = |tree: &[u8]| {
            lookup(tree, 0, &name, ERROR_RESOURCE_NAME_NOT_FOUND).and_then(subdirectory)
        };
        assert_eq!(find(&tree), Ok(32));
        assert_eq!(find(&tree[..27]), Err(ERROR_BAD_EXE_FORMAT));
        tree[23] = 0;
        assert_eq!(find(&tree), Err(ERROR_BAD_EXE_FORMAT));
        tree[19] = 0;
        assert_eq!(find(&tree), Err(ERROR_BAD_EXE_FORMAT));
    }
}
