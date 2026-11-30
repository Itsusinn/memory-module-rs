// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
#![allow(non_snake_case)]

use crate::*;
use object::{
    endian::LittleEndian as LE,
    read::pe::{ImageNtHeaders, NativePeFile},
};
use std::{
    ffi::CStr,
    mem::{size_of, zeroed},
    ptr::{self, null_mut},
    slice,
};
#[cfg(target_pointer_width = "32")]
use windows_sys::Win32::System::{
    Diagnostics::Debug::{
        IMAGE_NT_HEADERS32 as IMAGE_NT_HEADERS, IMAGE_OPTIONAL_HEADER32 as IMAGE_OPTIONAL_HEADER,
    },
    SystemServices::IMAGE_TLS_DIRECTORY32 as IMAGE_TLS_DIRECTORY,
};
#[cfg(target_pointer_width = "64")]
use windows_sys::Win32::System::{
    Diagnostics::Debug::{
        IMAGE_NT_HEADERS64 as IMAGE_NT_HEADERS, IMAGE_OPTIONAL_HEADER64 as IMAGE_OPTIONAL_HEADER,
    },
    SystemServices::IMAGE_TLS_DIRECTORY64 as IMAGE_TLS_DIRECTORY,
};
use windows_sys::Win32::{
    Foundation::*,
    System::{
        Diagnostics::Debug::IMAGE_SECTION_HEADER,
        LibraryLoader::{GetProcAddress, LoadLibraryA},
        Memory::*,
        SystemInformation::{GetNativeSystemInfo, SYSTEM_INFO},
        SystemServices::{IMAGE_BASE_RELOCATION, IMAGE_EXPORT_DIRECTORY, IMAGE_IMPORT_DESCRIPTOR},
    },
};

type LoadResult<T> = Result<T, u32>;
type Entry = unsafe extern "system" fn(*mut c_void, u32, *mut c_void) -> i32;

const fn machine() -> u16 {
    if cfg!(target_arch = "aarch64") {
        0xaa64
    } else if cfg!(target_arch = "x86_64") {
        0x8664
    } else {
        0x14c
    }
}

pub(crate) struct Module {
    headers: *mut IMAGE_NT_HEADERS,
    base: *mut u8,
    size: usize,
    initialized: bool,
    relocated: bool,
    free: custom_free_fn,
    load: custom_load_library_fn,
    resolve: custom_get_proc_address_fn,
    unload: custom_free_library_fn,
    userdata: *mut c_void,
    dependencies: Vec<HCUSTOMMODULE>,
    #[cfg(feature = "module-registration")]
    registration: Option<Box<crate::registration::Registration>>,
}

impl Module {
    pub(crate) unsafe fn address<T>(&self, rva: usize, count: usize) -> LoadResult<*mut T> {
        unsafe {
            let length = size_of::<T>()
                .checked_mul(count)
                .ok_or(ERROR_BAD_EXE_FORMAT)?;
            if rva > self.size || length > self.size - rva {
                return Err(ERROR_BAD_EXE_FORMAT);
            }
            Ok(self.base.add(rva).cast())
        }
    }

    pub(crate) unsafe fn directory(&self, index: usize) -> (usize, usize) {
        unsafe {
            let directory = &(*self.headers).OptionalHeader.DataDirectory[index];
            (directory.VirtualAddress as usize, directory.Size as usize)
        }
    }

    unsafe fn c_string(&self, rva: usize) -> LoadResult<&CStr> {
        unsafe {
            let pointer = self.address::<u8>(rva, 1)?;
            let bytes = slice::from_raw_parts(pointer, self.size - rva);
            CStr::from_bytes_until_nul(bytes).map_err(|_| 193)
        }
    }

    unsafe fn relocate(&mut self, preferred: usize) -> LoadResult<()> {
        unsafe {
            let delta = self.base.addr().wrapping_sub(preferred);
            if delta == 0 {
                self.relocated = true;
                return Ok(());
            }
            let (start, size) = self.directory(5);
            if size == 0 {
                return Ok(());
            }
            self.address::<u8>(start, size)?;
            let mut offset = 0;
            while offset < size {
                let block = self
                    .address::<IMAGE_BASE_RELOCATION>(start + offset, 1)?
                    .read_unaligned();
                if block.VirtualAddress == 0 {
                    break;
                }
                let length = block.SizeOfBlock as usize;
                if length < 8 || !length.is_multiple_of(2) || length > size - offset {
                    return Err(ERROR_BAD_EXE_FORMAT);
                }
                let entries = self.address::<u16>(start + offset + 8, (length - 8) / 2)?;
                for index in 0..(length - 8) / 2 {
                    let item = entries.add(index).read_unaligned();
                    let target = block.VirtualAddress as usize + usize::from(item & 0xfff);
                    match item >> 12 {
                        0 => {}
                        3 => {
                            let pointer = self.address::<u32>(target, 1)?;
                            pointer.write_unaligned(
                                pointer.read_unaligned().wrapping_add(delta as u32),
                            );
                        }
                        #[cfg(target_pointer_width = "64")]
                        10 => {
                            let pointer = self.address::<u64>(target, 1)?;
                            pointer.write_unaligned(
                                pointer.read_unaligned().wrapping_add(delta as u64),
                            );
                        }
                        _ => {}
                    }
                }
                offset += length;
            }
            self.relocated = true;
            Ok(())
        }
    }

    unsafe fn imports(&mut self) -> LoadResult<()> {
        unsafe {
            let (start, size) = self.directory(1);
            if size == 0 {
                return Ok(());
            }
            let mut offset = start;
            loop {
                let descriptor = self
                    .address::<IMAGE_IMPORT_DESCRIPTOR>(offset, 1)?
                    .read_unaligned();
                if descriptor.Name == 0 {
                    break;
                }
                let name = self.c_string(descriptor.Name as usize)?;
                let handle = (self.load)(name.as_ptr(), self.userdata);
                if handle.is_null() {
                    return Err(ERROR_MOD_NOT_FOUND);
                }
                if self.dependencies.try_reserve(1).is_err() {
                    (self.unload)(handle, self.userdata);
                    return Err(ERROR_OUTOFMEMORY);
                }
                self.dependencies.push(handle);
                let original = descriptor.Anonymous.OriginalFirstThunk;
                let thunk = if original == 0 {
                    descriptor.FirstThunk
                } else {
                    original
                } as usize;
                let mut index = 0;
                loop {
                    let value = self.address::<usize>(thunk + index, 1)?.read_unaligned();
                    if value == 0 {
                        break;
                    }
                    let ordinal_flag = 1usize << (usize::BITS - 1);
                    let symbol = if value & ordinal_flag != 0 {
                        (value & 0xffff) as *const i8
                    } else {
                        self.c_string(value + 2)?.as_ptr()
                    };
                    let address = (self.resolve)(handle, symbol, self.userdata);
                    if address.is_null() {
                        return Err(ERROR_PROC_NOT_FOUND);
                    }
                    self.address::<usize>(descriptor.FirstThunk as usize + index, 1)?
                        .write_unaligned(address as usize);
                    index += size_of::<usize>();
                }
                offset += size_of::<IMAGE_IMPORT_DESCRIPTOR>();
            }
            Ok(())
        }
    }

    unsafe fn finish_sections(
        &self,
        sections: &[IMAGE_SECTION_HEADER],
        page_size: usize,
    ) -> LoadResult<()> {
        unsafe {
            const DISCARDABLE: u32 = 0x02000000;
            let mut groups: Vec<(usize, usize, u32)> = Vec::new();
            for section in sections {
                let start = section.VirtualAddress as usize;
                let size = if section.SizeOfRawData != 0 {
                    section.SizeOfRawData as usize
                } else if section.Characteristics & 0x40 != 0 {
                    (*self.headers).OptionalHeader.SizeOfInitializedData as usize
                } else if section.Characteristics & 0x80 != 0 {
                    (*self.headers).OptionalHeader.SizeOfUninitializedData as usize
                } else {
                    0
                };
                self.address::<u8>(start, size)?;
                if let Some((previous, length, flags)) = groups.last_mut() {
                    let aligned = start & !(page_size - 1);
                    if (*previous & !(page_size - 1)) == aligned || *previous + *length > aligned {
                        let discardable = *flags & section.Characteristics & DISCARDABLE;
                        *flags = (*flags | section.Characteristics) & !DISCARDABLE | discardable;
                        *length = start + size - *previous;
                        continue;
                    }
                }
                groups.push((start, size, section.Characteristics));
            }
            for (index, &(start, size, flags)) in groups.iter().enumerate() {
                if size == 0 {
                    continue;
                }
                let address = self.base.add(start);
                if flags & DISCARDABLE != 0 {
                    if start.is_multiple_of(page_size)
                        && (index + 1 == groups.len()
                            || (*self.headers).OptionalHeader.SectionAlignment as usize
                                == page_size
                            || size.is_multiple_of(page_size))
                    {
                        (self.free)(address.cast(), size, MEM_DECOMMIT, self.userdata);
                    }
                    continue;
                }
                let executable = flags & 0x20000000 != 0;
                let readable = flags & 0x40000000 != 0;
                let writable = flags & 0x80000000 != 0;
                let mut protect = match (executable, readable, writable) {
                    (false, false, false) => PAGE_NOACCESS,
                    (false, false, true) => PAGE_WRITECOPY,
                    (false, true, false) => PAGE_READONLY,
                    (false, true, true) => PAGE_READWRITE,
                    (true, false, false) => PAGE_EXECUTE,
                    (true, false, true) => PAGE_EXECUTE_WRITECOPY,
                    (true, true, false) => PAGE_EXECUTE_READ,
                    (true, true, true) => PAGE_EXECUTE_READWRITE,
                };
                if flags & 0x04000000 != 0 {
                    protect |= PAGE_NOCACHE;
                }
                let mut previous = 0;
                if VirtualProtect(address.cast(), size, protect, &mut previous) == 0 {
                    return Err(GetLastError());
                }
            }
            windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                self.base.cast(),
                self.size,
            );
            Ok(())
        }
    }

    unsafe fn initialize(&mut self, registration_name: Option<&[u16]>) -> LoadResult<()> {
        unsafe {
            let (tls_rva, _) = self.directory(9);
            if tls_rva != 0 {
                let tls = &*self.address::<IMAGE_TLS_DIRECTORY>(tls_rva, 1)?;
                if registration_name.is_some()
                    && (tls.StartAddressOfRawData != tls.EndAddressOfRawData
                        || tls.SizeOfZeroFill != 0)
                {
                    return Err(ERROR_NOT_SUPPORTED);
                }
            }
            #[cfg(feature = "module-registration")]
            if let Some(name) = registration_name {
                if (*self.headers).FileHeader.Characteristics & 0x2000 == 0 {
                    return Err(ERROR_NOT_SUPPORTED);
                }
                self.registration = Some(crate::registration::register(
                    self.base,
                    self.headers,
                    name,
                )?);
            }
            if tls_rva != 0 {
                let tls = &*self.address::<IMAGE_TLS_DIRECTORY>(tls_rva, 1)?;
                let mut callbacks = tls.AddressOfCallBacks as usize as *const usize;
                if !callbacks.is_null() {
                    for _ in 0..self.size / size_of::<usize>() {
                        let callback = callbacks.read_unaligned();
                        if callback == 0 {
                            break;
                        }
                        let callback: Entry = std::mem::transmute(callback);
                        callback(self.base.cast(), 1, null_mut());
                        callbacks = callbacks.add(1);
                    }
                }
            }
            let entry = (*self.headers).OptionalHeader.AddressOfEntryPoint as usize;
            if entry != 0 && (*self.headers).FileHeader.Characteristics & 0x2000 != 0 {
                let entry: Entry = std::mem::transmute(self.address::<u8>(entry, 1)?);
                if entry(self.base.cast(), 1, null_mut()) == 0 {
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

fn parse_file(data: &[u8]) -> LoadResult<NativePeFile<'_>> {
    let image = NativePeFile::parse(data).map_err(|_| ERROR_BAD_EXE_FORMAT)?;
    let header = image.nt_headers().file_header();
    if header.machine.get(LE) != object::pe::Machine(machine())
        || header.size_of_optional_header.get(LE) as usize != size_of::<IMAGE_OPTIONAL_HEADER>()
        || header.number_of_sections.get(LE) == 0
    {
        return Err(ERROR_BAD_EXE_FORMAT);
    }
    Ok(image)
}

struct Callbacks {
    alloc: custom_alloc_fn,
    free: custom_free_fn,
    load_library: custom_load_library_fn,
    resolve: custom_get_proc_address_fn,
    unload: custom_free_library_fn,
    userdata: *mut c_void,
}

impl Default for Callbacks {
    fn default() -> Self {
        Self {
            alloc: MemoryDefaultAlloc,
            free: MemoryDefaultFree,
            load_library: MemoryDefaultLoadLibrary,
            resolve: MemoryDefaultGetProcAddress,
            unload: MemoryDefaultFreeLibrary,
            userdata: null_mut(),
        }
    }
}

unsafe fn load(
    data: *const c_void,
    size: usize,
    callbacks: Callbacks,
    name: Option<&[u16]>,
) -> LoadResult<HMEMORYMODULE> {
    unsafe {
        let Callbacks {
            alloc,
            free,
            load_library,
            resolve,
            unload,
            userdata,
        } = callbacks;
        if data.is_null() || size > isize::MAX as usize {
            return Err(ERROR_INVALID_DATA);
        }
        let file = slice::from_raw_parts(data.cast::<u8>(), size);
        let image = parse_file(file)?;
        let offset = image.dos_header().nt_headers_offset() as usize;
        // The object parser validates the file layout. The native SDK headers
        // contain integer fields and unions, and are copied only after checking
        // the complete native structure's byte range.
        let native = file
            .get(
                offset
                    ..offset
                        .checked_add(size_of::<IMAGE_NT_HEADERS>())
                        .ok_or(ERROR_INVALID_DATA)?,
            )
            .ok_or(ERROR_INVALID_DATA)?;
        let nt = native.as_ptr().cast::<IMAGE_NT_HEADERS>().read_unaligned();
        if !nt.OptionalHeader.SectionAlignment.is_power_of_two() {
            return Err(ERROR_BAD_EXE_FORMAT);
        }
        let section_offset = offset + size_of::<IMAGE_NT_HEADERS>();
        const {
            assert!(
                size_of::<IMAGE_SECTION_HEADER>() == size_of::<object::pe::ImageSectionHeader>()
            );
        }
        let sections: Vec<_> = image
            .section_table()
            .iter()
            .map(|section| {
                ptr::from_ref(section)
                    .cast::<IMAGE_SECTION_HEADER>()
                    .read_unaligned()
            })
            .collect();
        let mut info: SYSTEM_INFO = zeroed();
        GetNativeSystemInfo(&mut info);
        let page = info.dwPageSize as usize;
        let image_size = nt.OptionalHeader.SizeOfImage as usize;
        let aligned = image_size
            .checked_add(page - 1)
            .ok_or(ERROR_BAD_EXE_FORMAT)?
            & !(page - 1);
        let headers_size = nt.OptionalHeader.SizeOfHeaders as usize;
        if image_size == 0
            || aligned > isize::MAX as usize
            || headers_size > image_size
            || headers_size > file.len()
            || section_offset + sections.len() * size_of::<IMAGE_SECTION_HEADER>() > headers_size
        {
            return Err(ERROR_BAD_EXE_FORMAT);
        }
        let preferred = nt.OptionalHeader.ImageBase as usize;
        let mut base = alloc(
            preferred as *mut c_void,
            aligned,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
            userdata,
        );
        if base.is_null() {
            base = alloc(
                null_mut(),
                aligned,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
                userdata,
            );
        }
        if base.is_null() {
            return Err(ERROR_OUTOFMEMORY);
        }
        let mut module = Box::new(Module {
            headers: (base as *mut u8).add(offset).cast(),
            base: base.cast(),
            size: aligned,
            initialized: false,
            relocated: false,
            free,
            load: load_library,
            resolve,
            unload,
            userdata,
            dependencies: Vec::new(),
            #[cfg(feature = "module-registration")]
            registration: None,
        });
        let result = (|| {
            if alloc(base, headers_size, MEM_COMMIT, PAGE_READWRITE, userdata).is_null() {
                return Err(GetLastError());
            }
            ptr::copy_nonoverlapping(file.as_ptr(), module.base, headers_size);
            (*module.headers).OptionalHeader.ImageBase = module.base as usize as _;
            for section in &sections {
                let count = section.SizeOfRawData as usize;
                let destination = module.address::<u8>(
                    section.VirtualAddress as usize,
                    count.max(section.Misc.VirtualSize as usize),
                )?;
                let start = section.PointerToRawData as usize;
                if start > file.len() || count > file.len() - start {
                    return Err(ERROR_INVALID_DATA);
                }
                if count != 0 {
                    if alloc(
                        destination.cast(),
                        count,
                        MEM_COMMIT,
                        PAGE_READWRITE,
                        userdata,
                    )
                    .is_null()
                    {
                        return Err(GetLastError());
                    }
                    ptr::copy_nonoverlapping(file.as_ptr().add(start), destination, count);
                }
            }
            module.relocate(preferred)?;
            module.imports()?;
            module.finish_sections(&sections, page)?;
            module.initialize(name)
        })();
        let handle = Box::into_raw(module).cast();
        if let Err(error) = result {
            MemoryFreeLibrary(handle);
            return Err(error);
        }
        Ok(handle)
    }
}

fn report(result: LoadResult<HMEMORYMODULE>) -> HMEMORYMODULE {
    match result {
        Ok(module) => module,
        Err(error) => {
            unsafe { SetLastError(error) };
            ptr::null()
        }
    }
}

/// Load a trusted PE image. The input must remain readable for the call.
/// Load a PE image from readable, trusted DLL/EXE bytes.
///
/// # Safety
/// Data must reference size readable bytes of compatible code. Keep the returned
/// handle alive until all calls finish, then release it with MemoryFreeLibrary.
pub unsafe fn MemoryLoadLibrary(data: *const c_void, size: usize) -> HMEMORYMODULE {
    unsafe { report(load(data, size, Callbacks::default(), None)) }
}

/// Load a PE image with custom allocation and dependency callbacks.
///
/// # Safety
/// The input requirements match MemoryLoadLibrary. Callbacks and userdata must
/// remain valid until unload. Allocations must satisfy VirtualAlloc semantics.
#[expect(
    clippy::too_many_arguments,
    reason = "preserve the Rust call signature"
)]
pub unsafe fn MemoryLoadLibraryEx(
    data: *const c_void,
    size: usize,
    alloc: custom_alloc_fn,
    free: custom_free_fn,
    library: custom_load_library_fn,
    resolve: custom_get_proc_address_fn,
    unload: custom_free_library_fn,
    userdata: *mut c_void,
) -> HMEMORYMODULE {
    unsafe {
        report(load(
            data,
            size,
            Callbacks {
                alloc,
                free,
                load_library: library,
                resolve,
                unload,
                userdata,
            },
            None,
        ))
    }
}

#[cfg(feature = "module-registration")]
/// Load a trusted DLL and register its native module identity.
///
/// Name is a UTF-16 stem of 1..=200 ASCII letters, digits, hyphens or underscores.
/// A unique address suffix and .dll are appended. Windows x64/ARM64 MSVC only.
///
/// # Safety
/// Data must satisfy MemoryLoadLibrary requirements. Name must be a readable
/// NUL-terminated UTF-16 string. All native references must end before unload.
pub unsafe fn MemoryLoadLibraryRegistered(
    data: *const c_void,
    size: usize,
    name: *const u16,
) -> HMEMORYMODULE {
    unsafe {
        if name.is_null() {
            SetLastError(ERROR_INVALID_NAME);
            return ptr::null();
        }
        let mut length = 0;
        while length <= 200 && *name.add(length) != 0 {
            let value = *name.add(length);
            if value > 127 || !(value as u8).is_ascii_alphanumeric() && value != 45 && value != 95 {
                SetLastError(ERROR_INVALID_NAME);
                return ptr::null();
            }
            length += 1;
        }
        if length == 0 || length > 200 {
            SetLastError(ERROR_INVALID_NAME);
            return ptr::null();
        }
        report(load(
            data,
            size,
            Callbacks::default(),
            Some(slice::from_raw_parts(name, length)),
        ))
    }
}

/// Resolve an export by NUL-terminated name or integer ordinal.
///
/// # Safety
/// Handle must be a live module. A name above 65535 must point to a readable C
/// string. The returned pointer is valid only while the module is live.
pub unsafe fn MemoryGetProcAddress(handle: HMEMORYMODULE, name: *const c_char) -> *mut c_void {
    unsafe {
        let result = (|| -> LoadResult<*mut c_void> {
            let module = &*handle.cast::<Module>();
            let (rva, size) = module.directory(0);
            if size == 0 {
                return Err(ERROR_PROC_NOT_FOUND);
            }
            let exports = module
                .address::<IMAGE_EXPORT_DIRECTORY>(rva, 1)?
                .read_unaligned();
            let index = if name as usize <= 0xffff {
                (name as usize)
                    .checked_sub(exports.Base as usize)
                    .ok_or(ERROR_PROC_NOT_FOUND)?
            } else {
                let wanted = CStr::from_ptr(name);
                let names = module.address::<u32>(
                    exports.AddressOfNames as usize,
                    exports.NumberOfNames as usize,
                )?;
                let ordinals = module.address::<u16>(
                    exports.AddressOfNameOrdinals as usize,
                    exports.NumberOfNames as usize,
                )?;
                let mut found = None;
                for i in 0..exports.NumberOfNames as usize {
                    if module.c_string(names.add(i).read_unaligned() as usize)? == wanted {
                        found = Some(ordinals.add(i).read_unaligned() as usize);
                        break;
                    }
                }
                found.ok_or(ERROR_PROC_NOT_FOUND)?
            };
            if index >= exports.NumberOfFunctions as usize {
                return Err(ERROR_PROC_NOT_FOUND);
            }
            let functions = module.address::<u32>(
                exports.AddressOfFunctions as usize,
                exports.NumberOfFunctions as usize,
            )?;
            let target = functions.add(index).read_unaligned() as usize;
            if target == 0 {
                return Err(ERROR_PROC_NOT_FOUND);
            }
            Ok(module.address::<u8>(target, 1)?.cast())
        })();
        match result {
            Ok(address) => address.cast(),
            Err(error) => {
                SetLastError(error);
                ptr::null_mut()
            }
        }
    }
}

/// Detach, unregister and release an owned module.
///
/// # Safety
/// Handle must be null or an owned live handle, with all calls, callbacks and
/// native references completed. Successful release invalidates the handle.
pub unsafe fn MemoryFreeLibrary(handle: HMEMORYMODULE) {
    unsafe {
        if handle.is_null() {
            return;
        }
        let module = &mut *handle.cast_mut().cast::<Module>();
        if module.initialized {
            let entry: Entry = std::mem::transmute(
                module
                    .base
                    .add((*module.headers).OptionalHeader.AddressOfEntryPoint as usize),
            );
            entry(module.base.cast(), 0, null_mut());
            module.initialized = false;
        }
        #[cfg(feature = "module-registration")]
        if let Some(registration) = module.registration.as_ref() {
            if !registration.unregister() {
                return;
            }
            module.registration = None;
        }
        for dependency in module.dependencies.drain(..) {
            (module.unload)(dependency, module.userdata);
        }
        (module.free)(module.base.cast(), 0, MEM_RELEASE, module.userdata);
        drop(Box::from_raw(handle.cast_mut().cast::<Module>()));
    }
}

/// Run the entry point of a relocated executable image, or return -1.
///
/// # Safety
/// Handle must be a live module containing trusted executable code. The entry
/// point executes in the current process and may terminate the process.
pub unsafe fn MemoryCallEntryPoint(handle: HMEMORYMODULE) -> i32 {
    unsafe {
        if handle.is_null() {
            return -1;
        }
        let module = &*handle.cast::<Module>();
        let nt = &*module.headers;
        if nt.FileHeader.Characteristics & 0x2000 != 0
            || !module.relocated
            || nt.OptionalHeader.AddressOfEntryPoint == 0
        {
            return -1;
        }
        let entry: unsafe extern "system" fn() -> i32 = std::mem::transmute(
            module
                .base
                .add(nt.OptionalHeader.AddressOfEntryPoint as usize),
        );
        entry()
    }
}

/// Default VirtualAlloc callback.
///
/// # Safety
/// Address, size and flags must satisfy the VirtualAlloc contract.
pub unsafe fn MemoryDefaultAlloc(
    address: *mut c_void,
    size: usize,
    kind: u32,
    protect: u32,
    _: *mut c_void,
) -> *mut c_void {
    unsafe { VirtualAlloc(address.cast(), size, kind, protect).cast() }
}
/// Default VirtualFree callback.
///
/// # Safety
/// Address, size and flags must satisfy the VirtualFree contract.
pub unsafe fn MemoryDefaultFree(
    address: *mut c_void,
    size: usize,
    kind: u32,
    _: *mut c_void,
) -> i32 {
    unsafe { VirtualFree(address.cast(), size, kind) }
}
/// Default system dependency loader.
///
/// # Safety
/// Name must point to a readable NUL-terminated dependency name.
pub unsafe fn MemoryDefaultLoadLibrary(name: *const c_char, _: *mut c_void) -> HCUSTOMMODULE {
    unsafe { LoadLibraryA(name.cast()).cast() }
}
/// Default system symbol resolver.
///
/// # Safety
/// Module must be live and name must be a valid symbol name or ordinal.
pub unsafe fn MemoryDefaultGetProcAddress(
    module: HCUSTOMMODULE,
    name: *const c_char,
    _: *mut c_void,
) -> *mut c_void {
    unsafe {
        GetProcAddress(module.cast_mut().cast(), name.cast()).map_or(ptr::null_mut(), |function| {
            function as *const () as *mut c_void
        })
    }
}
/// Default system dependency release callback.
///
/// # Safety
/// Module must be an owned reference returned by the system loader.
pub unsafe fn MemoryDefaultFreeLibrary(module: HCUSTOMMODULE, _: *mut c_void) {
    unsafe {
        FreeLibrary(module.cast_mut().cast());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module_in(memory: &mut [u64]) -> Module {
        let base = memory.as_mut_ptr().cast::<u8>();
        let headers = base.cast::<IMAGE_NT_HEADERS>();
        unsafe {
            headers.write(zeroed());
        }
        Module {
            headers,
            base,
            size: std::mem::size_of_val(memory),
            initialized: false,
            relocated: false,
            free: MemoryDefaultFree,
            load: MemoryDefaultLoadLibrary,
            resolve: MemoryDefaultGetProcAddress,
            unload: MemoryDefaultFreeLibrary,
            userdata: null_mut(),
            dependencies: Vec::new(),
            #[cfg(feature = "module-registration")]
            registration: None,
        }
    }

    #[test]
    fn pe_headers_validate_architecture_alignment_and_truncation() {
        let mut bytes = vec![0u8; 513];
        let image = &mut bytes[1..];
        image[..2].copy_from_slice(b"MZ");
        image[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
        image[64..68].copy_from_slice(b"PE\0\0");
        image[68..70].copy_from_slice(&machine().to_le_bytes());
        image[70..72].copy_from_slice(&1u16.to_le_bytes());
        image[84..86].copy_from_slice(&(size_of::<IMAGE_OPTIONAL_HEADER>() as u16).to_le_bytes());
        let magic = if cfg!(target_pointer_width = "64") {
            0x20bu16
        } else {
            0x10b
        };
        image[88..90].copy_from_slice(&magic.to_le_bytes());
        let directories = if cfg!(target_pointer_width = "64") {
            196
        } else {
            180
        };
        image[directories..directories + 4].copy_from_slice(&16u32.to_le_bytes());
        assert_eq!(parse_file(image).unwrap().section_table().len(), 1);
        let minimum = 64 + size_of::<IMAGE_NT_HEADERS>() + size_of::<IMAGE_SECTION_HEADER>();
        assert!(parse_file(&image[..minimum - 1]).is_err());
        image[68..70].copy_from_slice(&0xffffu16.to_le_bytes());
        assert!(parse_file(image).is_err());
        assert!(parse_file(&[]).is_err());
    }

    #[test]
    fn image_ranges_reject_overflow_and_out_of_bounds_access() {
        let mut memory = vec![0u64; 512];
        let module = module_in(&mut memory);
        unsafe {
            assert!(module.address::<u64>(module.size - 8, 1).is_ok());
            assert!(module.address::<u64>(module.size - 7, 1).is_err());
            assert!(module.address::<u64>(0, usize::MAX).is_err());
            assert!(module.address::<u8>(usize::MAX, 1).is_err());
        }
    }

    #[test]
    fn relocation_patches_only_the_selected_target() {
        let mut memory = vec![0u64; 512];
        let mut module = module_in(&mut memory);
        unsafe {
            (*module.headers).OptionalHeader.DataDirectory[5].VirtualAddress = 0x200;
            (*module.headers).OptionalHeader.DataDirectory[5].Size = 12;
            module.address::<u32>(0x200, 1).unwrap().write(0x400);
            module.address::<u32>(0x204, 1).unwrap().write(12);
            let kind = if cfg!(target_pointer_width = "64") {
                10
            } else {
                3
            };
            module
                .address::<u16>(0x208, 1)
                .unwrap()
                .write((kind << 12) | 8);
            module.address::<usize>(0x408, 1).unwrap().write(17);
            module.address::<usize>(0x410, 1).unwrap().write(23);
            let preferred = module.base.addr().wrapping_sub(0x10000);
            module.relocate(preferred).unwrap();
            assert!(module.relocated);
            assert_eq!(module.address::<usize>(0x408, 1).unwrap().read(), 0x10011);
            assert_eq!(module.address::<usize>(0x410, 1).unwrap().read(), 23);
            module.address::<u32>(0x204, 1).unwrap().write(7);
            assert_eq!(module.relocate(preferred), Err(ERROR_BAD_EXE_FORMAT));
        }
    }
}
