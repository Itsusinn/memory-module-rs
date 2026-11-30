// Adapted from MemoryModulePP, commit 588b48ebc728bb24438d2db71cf2747454593bdb.
// See LICENSE-MIT for the original MIT license.
//! Native registration owns stable loader entries; probes and mutations are separate.
#![deny(unsafe_op_in_unsafe_fn)]
use std::{
    cell::{Cell, UnsafeCell},
    mem::{offset_of, size_of, zeroed},
    ptr::{self, null_mut},
};
use windows_sys::Win32::Foundation::UNICODE_STRING as Unicode;
#[cfg(target_pointer_width = "32")]
use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_NT_HEADERS32 as IMAGE_NT_HEADERS;
#[cfg(target_pointer_width = "64")]
use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_NT_HEADERS64 as IMAGE_NT_HEADERS;
use windows_sys::Win32::{
    Foundation::*,
    Storage::FileSystem::GetFullPathNameW,
    System::{
        Kernel::LIST_ENTRY as List,
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
        SystemInformation::{GetSystemTimeAsFileTime, OSVERSIONINFOW},
    },
};

#[cfg(any(target_arch = "aarch64", test))]
mod arm64;
mod discovery;
mod image_lock;
mod image_table;
mod layout;
mod links;
mod memory;
mod sync;

use discovery::{
    find_entry, find_hash, find_images, find_tree, headers, image_entry, name_hash, sections,
};
use image_lock::find_image_lock;
use image_table::ImageTableRef;
use layout::*;
use links::{append, remove};
use memory::read;
use sync::LoaderGuard;

pub(crate) struct Registration {
    entry: UnsafeCell<LdrEntry>,
    ddag: UnsafeCell<Ddag>,
    tree: *mut Tree,
    images: ImageTableRef,
    lock: LockLoader,
    unlock: UnlockLoader,
    remove: RemoveNode,
    name: Vec<u16>,
    full_name: Vec<u16>,
    registered: Cell<bool>,
}

impl Registration {
    // These self-links are accessed by Windows between Rust API calls.
    // Shared borrows keep the UnsafeCell storage available to native pointers.
    unsafe fn initialize_ddag(&self) {
        unsafe {
            let entry = self.entry.get();
            (*self.ddag.get()).count = 1;
            (*self.ddag.get()).state = 9;
            (*self.ddag.get()).modules = List {
                Flink: ptr::addr_of_mut!((*entry).node_module),
                Blink: ptr::addr_of_mut!((*entry).node_module),
            };
            (*entry).node_module = List {
                Flink: ptr::addr_of_mut!((*self.ddag.get()).modules),
                Blink: ptr::addr_of_mut!((*self.ddag.get()).modules),
            };
            (*entry).ddag = self.ddag.get();
        }
    }

    pub(crate) unsafe fn initialized(&self) {
        unsafe {
            if let Ok(_guard) = LoaderGuard::acquire(self.lock, self.unlock) {
                (*self.entry.get()).flags |= 0x80000;
            }
        }
    }
    pub(crate) unsafe fn unregister(&self) -> bool {
        unsafe {
            if !self.registered.get() {
                return true;
            }
            let result = (|| {
                let _guard = LoaderGuard::acquire(self.lock, self.unlock)?;
                self.images.remove((*self.entry.get()).base)?;
                (self.remove)(self.tree, ptr::addr_of_mut!((*self.entry.get()).base_node));
                remove(ptr::addr_of_mut!((*self.entry.get()).hash));
                remove(ptr::addr_of_mut!((*self.entry.get()).load));
                remove(ptr::addr_of_mut!((*self.entry.get()).memory));
                remove(ptr::addr_of_mut!((*self.entry.get()).init));
                self.registered.set(false);
                Ok::<_, u32>(())
            })();
            if let Err(error) = result {
                SetLastError(error);
                return false;
            }
            true
        }
    }
}

impl Registration {
    unsafe fn initialize_entry(
        &self,
        base: *mut u8,
        nt: *const IMAGE_NT_HEADERS,
        hash: HashName,
    ) -> Result<(), u32> {
        // SAFETY: the boxed owner has a stable address, its name buffers are
        // finalized, and the validated PE headers remain readable.
        unsafe {
            let entry = self.entry.get();
            (*entry).base = base as usize;
            (*entry).entry = if (*nt).OptionalHeader.AddressOfEntryPoint == 0 {
                0
            } else {
                base as usize + (*nt).OptionalHeader.AddressOfEntryPoint as usize
            };
            (*entry).image_size = (*nt).OptionalHeader.SizeOfImage;
            (*entry).full_name = Unicode {
                Buffer: self.full_name.as_ptr().cast_mut(),
                Length: ((self.full_name.len() - 1) * 2) as u16,
                MaximumLength: (self.full_name.len() * 2) as u16,
            };
            (*entry).name = Unicode {
                Buffer: self.name.as_ptr().cast_mut(),
                Length: ((self.name.len() - 1) * 2) as u16,
                MaximumLength: (self.name.len() * 2) as u16,
            };
            (*entry).flags = 0x4 | 0x40 | 0x80 | 0x4000 | 0x40000;
            (*entry).load_count = 1;
            (*entry).references = 1;
            (*entry).timestamp = (*nt).FileHeader.TimeDateStamp;
            (*entry).original_base = (*nt).OptionalHeader.ImageBase as usize;
            (*entry).checksum = (*nt).OptionalHeader.CheckSum;
            (*entry).reason = 4;
            GetSystemTimeAsFileTime(ptr::addr_of_mut!((*entry).load_time).cast());
            (*entry).name_hash = name_hash(hash, (*entry).name).ok_or(ERROR_NOT_SUPPORTED)?;
            self.initialize_ddag();
            Ok(())
        }
    }

    unsafe fn link(&self, base: *mut u8, insert: InsertNode, hash_table: *mut List, ldr: usize) {
        // SAFETY: discovery validated all native tables and register still
        // holds the loader lock. Entry and DDAG addresses stay stable in Box.
        unsafe {
            (*self.entry.get()).flags |= 0x200;
            let mut parent = null_mut();
            let mut node = (*self.tree).root;
            let mut right = false;
            while !node.is_null() {
                let current = (node as *mut u8)
                    .sub(offset_of!(LdrEntry, base_node))
                    .cast::<LdrEntry>();
                parent = node;
                right = base as usize > (*current).base;
                node = if right {
                    (*node).Anonymous1.Anonymous.Right
                } else {
                    (*node).Anonymous1.Anonymous.Left
                };
            }
            insert(
                self.tree,
                parent,
                u8::from(right),
                ptr::addr_of_mut!((*self.entry.get()).base_node),
            );
            append(
                hash_table.add(((*self.entry.get()).name_hash & 31) as usize),
                ptr::addr_of_mut!((*self.entry.get()).hash),
            );
            append(
                (load_head(ldr)) as _,
                ptr::addr_of_mut!((*self.entry.get()).load),
            );
            append(
                (load_head(ldr) + size_of::<List>()) as _,
                ptr::addr_of_mut!((*self.entry.get()).memory),
            );
            append(
                (load_head(ldr) + 2 * size_of::<List>()) as _,
                ptr::addr_of_mut!((*self.entry.get()).init),
            );
            self.registered.set(true);
        }
    }
}

fn registration_names(base: usize, name: &[u16]) -> Result<(Vec<u16>, Vec<u16>), u32> {
    let suffix = format!("-{:016X}.dll", base);
    let mut module_name = name.to_vec();
    module_name.extend(suffix.encode_utf16());
    module_name.push(0);
    let mut virtual_path: Vec<_> = "\\Memory\\".encode_utf16().collect();
    virtual_path.extend(&module_name);
    let mut full_name = vec![0u16; 32768];
    let length = unsafe {
        GetFullPathNameW(
            virtual_path.as_ptr(),
            full_name.len() as u32,
            full_name.as_mut_ptr(),
            null_mut(),
        )
    };
    if length == 0 || length as usize >= full_name.len() {
        return Err(ERROR_FILENAME_EXCED_RANGE);
    }
    full_name.truncate(length as usize + 1);
    Ok((module_name, full_name))
}

pub(crate) unsafe fn register(
    base: *mut u8,
    nt: *mut IMAGE_NT_HEADERS,
    name: &[u16],
) -> Result<Box<Registration>, u32> {
    unsafe {
        let ntdll = GetModuleHandleW(windows_sys::w!("ntdll.dll"));
        if ntdll.is_null() {
            return Err(GetLastError());
        }
        macro_rules! export {
            ($name:literal, $type:ty) => {{
                let function = GetProcAddress(ntdll, concat!($name, "\0").as_ptr())
                    .ok_or(ERROR_NOT_SUPPORTED)?;
                std::mem::transmute::<unsafe extern "system" fn() -> isize, $type>(function)
            }};
        }
        let version = export!(
            "RtlGetVersion",
            unsafe extern "system" fn(*mut OSVERSIONINFOW) -> i32
        );
        let mut os: OSVERSIONINFOW = zeroed();
        os.dwOSVersionInfoSize = size_of::<OSVERSIONINFOW>() as u32;
        if version(&mut os) < 0 || os.dwMajorVersion != 10 {
            return Err(ERROR_NOT_SUPPORTED);
        }
        let lock = export!("LdrLockLoaderLock", LockLoader);
        let unlock = export!("LdrUnlockLoaderLock", UnlockLoader);
        let insert = export!("RtlRbInsertNodeEx", InsertNode);
        let remove_node = export!("RtlRbRemoveNode", RemoveNode);
        let hash = export!("RtlHashUnicodeString", HashName);
        let _guard = LoaderGuard::acquire(lock, unlock)?;
        let current_peb = export!(
            "RtlGetCurrentPeb",
            unsafe extern "system" fn() -> *mut core::ffi::c_void
        );
        let peb = current_peb() as usize;
        let ldr = read::<usize>(peb + 3 * size_of::<usize>()).ok_or(ERROR_NOT_SUPPORTED)?;
        let live_entry = find_entry(load_head(ldr), ntdll as usize).ok_or(ERROR_NOT_SUPPORTED)?;
        let entry = read::<LdrEntry>(live_entry).ok_or(ERROR_NOT_SUPPORTED)?;
        let (nt_address, native) = headers(ntdll as usize).ok_or(ERROR_NOT_SUPPORTED)?;
        if entry.image_size != native.OptionalHeader.SizeOfImage
            || name_hash(hash, entry.name) != Some(entry.name_hash)
        {
            return Err(ERROR_NOT_SUPPORTED);
        }
        let data_sections =
            sections(ntdll as usize, nt_address, &native).ok_or(ERROR_NOT_SUPPORTED)?;
        let (section, data) = data_sections
            .iter()
            .find(|(section, _)| {
                &section.Name == b".data\0\0\0" && section.Characteristics & 0x80000000 != 0
            })
            .ok_or(ERROR_NOT_SUPPORTED)?;
        let size = section.Misc.VirtualSize as usize;
        let tree = find_tree(*data, size, live_entry).ok_or(ERROR_NOT_SUPPORTED)?;
        let hash_table = find_hash(*data, size, ldr, hash).ok_or(ERROR_NOT_SUPPORTED)?;
        let images = find_images(ntdll as usize, nt_address, &native).ok_or(ERROR_NOT_SUPPORTED)?;
        let image_lock = find_image_lock(ntdll as usize, nt_address, &native, images)
            .ok_or(ERROR_NOT_SUPPORTED)?;
        let (module_name, full_name) = registration_names(base as usize, name)?;
        let registration = Box::new(Registration {
            entry: UnsafeCell::new(zeroed()),
            ddag: UnsafeCell::new(zeroed()),
            tree,
            images: ImageTableRef::new(images, image_lock),
            lock,
            unlock,
            remove: remove_node,
            name: module_name,
            full_name,
            registered: Cell::new(false),
        });
        registration.initialize_entry(base, nt, hash)?;
        registration
            .images
            .insert(image_entry(base as usize, &*nt).ok_or(ERROR_INVALID_DATA)?)?;
        registration.link(base, insert, hash_table, ldr);
        Ok(registration)
    }
}

#[cfg(test)]
mod tests;
