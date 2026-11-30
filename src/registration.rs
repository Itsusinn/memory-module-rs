// Adapted from MemoryModulePP, commit 588b48ebc728bb24438d2db71cf2747454593bdb.
// See LICENSE-MIT for the original MIT license.
use std::{
    cell::{Cell, UnsafeCell},
    mem::{MaybeUninit, offset_of, size_of, zeroed},
    ptr::{self, null_mut},
};
use winapi::shared::winerror::*;
use winapi::um::winnt::{IMAGE_NT_HEADERS, IMAGE_SECTION_HEADER};
use windows_sys::Win32::{
    Foundation::{GetLastError, SetLastError},
    Storage::FileSystem::GetFullPathNameW,
    System::{
        Diagnostics::Debug::{ReadProcessMemory, RtlLookupFunctionEntry},
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
        Memory::{PAGE_READWRITE, VirtualProtect},
        SystemInformation::{GetSystemTimeAsFileTime, OSVERSIONINFOW},
        Threading::{AcquireSRWLockExclusive, GetCurrentProcess, ReleaseSRWLockExclusive, SRWLOCK},
    },
};

#[cfg(any(target_arch = "aarch64", test))]
mod arm64;

#[cfg(target_arch = "x86_64")]
use std::convert::TryInto;

#[cfg(target_arch = "aarch64")]
fn function_span(base: usize, size: usize, code: usize, limit: usize) -> Option<usize> {
    let mut image_base = 0;
    let function = unsafe { RtlLookupFunctionEntry(code, &mut image_base, null_mut()) };
    let [begin, unwind] = read::<[u32; 2]>(function as usize)?;
    if image_base != base {
        return None;
    }
    let instructions = match unwind & 3 {
        0 => {
            let address = base.checked_add(unwind as usize)?;
            if !inside(address, base, size, 4) {
                return None;
            }
            read::<u32>(address)? & 0x3ffff
        }
        1 | 2 => (unwind >> 2) & 0x7ff,
        _ => return None,
    } as usize;
    let start = base.checked_add(begin as usize)?;
    if code < start || !inside(start, base, size, instructions * 4) {
        return None;
    }
    Some(
        start
            .checked_add(instructions * 4)?
            .checked_sub(code)?
            .min(limit),
    )
}

#[cfg(target_arch = "aarch64")]
fn code_words(address: usize, length: usize) -> Option<Vec<u32>> {
    (0..length / 4).map(|i| read(address + i * 4)).collect()
}

#[cfg(target_arch = "aarch64")]
fn find_image_lock(
    base: usize,
    nt_address: usize,
    nt: &IMAGE_NT_HEADERS,
    table: *mut ImageTable,
) -> Option<*mut SRWLOCK> {
    let wrapper =
        unsafe { GetProcAddress(base as _, c"RtlPcToFileHeader".as_ptr().cast())? } as usize;
    let release =
        unsafe { GetProcAddress(base as _, c"RtlReleaseSRWLockShared".as_ptr().cast())? } as usize;
    let size = nt.OptionalHeader.SizeOfImage as usize;
    let code = code_words(wrapper, function_span(base, size, wrapper, 256)?)?;
    let writable = sections(base, nt_address, nt)?;
    let mut found = None;
    for (i, word) in code.iter().enumerate() {
        let Some(target) =
            arm64::branch(*word, wrapper + i * 4).filter(|&target| inside(target, base, size, 4))
        else {
            continue;
        };
        let Some(length) = function_span(base, size, target, 1024) else {
            continue;
        };
        let words = code_words(target, length)?;
        let Some(reference) = words.windows(2).enumerate().find_map(|(i, pair)| {
            arm64::address(pair[0], pair[1], target + i * 4)
                .filter(|&(_, address)| address == table as usize)
                .map(|_| i)
        }) else {
            continue;
        };
        for (i, pair) in words[..reference].windows(2).enumerate() {
            let Some((register, lock)) = arm64::address(pair[0], pair[1], target + i * 4) else {
                continue;
            };
            // A callee-saved address register must be used by both the inline
            // shared acquisition and the native shared release.
            if !(19..=28).contains(&register)
                || lock & 7 != 0
                || !writable.iter().any(|(section, start)| {
                    &section.Name == b".data\0\0\0"
                        && section.Characteristics & 0x80000000 != 0
                        && inside(
                            lock,
                            *start,
                            unsafe { *section.Misc.VirtualSize() } as usize,
                            size_of::<SRWLOCK>(),
                        )
                })
            {
                continue;
            }
            let acquired = words[i + 2..reference]
                .windows(3)
                .any(|code| arm64::acquire(code, register));
            let released = words[reference + 2..]
                .windows(2)
                .enumerate()
                .any(|(j, code)| {
                    arm64::release(code, target + (reference + 2 + j) * 4, register, release)
                });
            if acquired && released {
                if found.is_some() && found != Some(lock) {
                    return None;
                }
                found = Some(lock);
            }
        }
    }
    found.map(|address| address as _)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct List {
    next: *mut List,
    previous: *mut List,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Node {
    left: *mut Node,
    right: *mut Node,
    parent: usize,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Tree {
    root: *mut Node,
    minimum: *mut Node,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Unicode {
    length: u16,
    capacity: u16,
    buffer: *mut u16,
}
#[repr(C)]
struct Ddag {
    modules: List,
    tags: usize,
    count: u32,
    unloading: u32,
    lowest: u32,
    dependencies: usize,
    incoming: usize,
    state: i32,
    condense: usize,
    preorder: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct LdrEntry {
    load: List,
    memory: List,
    init: List,
    base: usize,
    entry: usize,
    image_size: u32,
    full_name: Unicode,
    name: Unicode,
    flags: u32,
    load_count: u16,
    tls: u16,
    hash: List,
    timestamp: u32,
    activation: usize,
    lock: usize,
    ddag: *mut Ddag,
    node_module: List,
    context: usize,
    parent_base: usize,
    switch_back: usize,
    base_node: Node,
    mapping_node: Node,
    original_base: usize,
    load_time: u64,
    name_hash: u32,
    reason: u32,
    path_options: u32,
    references: u32,
    dependent_flags: u32,
    signing: u8,
    checksum: u32,
    active_patch: usize,
    hot_patch: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct ImageEntry {
    exceptions: usize,
    base: usize,
    image_size: u32,
    exception_size: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct ImageTable {
    count: u32,
    capacity: u32,
    epoch: u32,
    overflow: u32,
    entries: [ImageEntry; 512],
}
type LockLoader = unsafe extern "system" fn(u32, *mut u32, *mut usize) -> i32;
type UnlockLoader = unsafe extern "system" fn(u32, usize) -> i32;
type InsertNode = unsafe extern "system" fn(*mut Tree, *mut Node, u8, *mut Node);
type RemoveNode = unsafe extern "system" fn(*mut Tree, *mut Node);
type HashName = unsafe extern "system" fn(*const Unicode, u8, u32, *mut u32) -> i32;

const _: () = {
    assert!(offset_of!(LdrEntry, base) == 0x30);
    assert!(offset_of!(LdrEntry, hash) == 0x70);
    assert!(offset_of!(LdrEntry, ddag) == 0x98);
    assert!(offset_of!(LdrEntry, base_node) == 0xc8);
    assert!(offset_of!(LdrEntry, name_hash) == 0x108);
    assert!(offset_of!(LdrEntry, references) == 0x114);
    assert!(offset_of!(LdrEntry, checksum) == 0x120);
    assert!(offset_of!(Ddag, state) == 0x38);
    assert!(size_of::<ImageEntry>() == 24);
};

pub(crate) struct Registration {
    entry: UnsafeCell<LdrEntry>,
    ddag: UnsafeCell<Ddag>,
    tree: *mut Tree,
    images: *mut ImageTable,
    image_lock: *mut SRWLOCK,
    lock: LockLoader,
    unlock: UnlockLoader,
    remove: RemoveNode,
    name: Vec<u16>,
    full_name: Vec<u16>,
    registered: Cell<bool>,
}

struct LoaderGuard {
    unlock: UnlockLoader,
    cookie: usize,
}
impl LoaderGuard {
    unsafe fn acquire(lock: LockLoader, unlock: UnlockLoader) -> Result<Self, u32> {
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
        unsafe {
            (self.unlock)(0, self.cookie);
        }
    }
}

// Private-layout probes copy POD values through the documented read API.
// An unreadable candidate returns None instead of raising a hardware exception.
fn read<T: Copy>(address: usize) -> Option<T> {
    let mut output = MaybeUninit::<T>::uninit();
    let mut count = 0;
    unsafe {
        if ReadProcessMemory(
            GetCurrentProcess(),
            address as _,
            output.as_mut_ptr().cast(),
            size_of::<T>(),
            &mut count,
        ) == 0
            || count != size_of::<T>()
        {
            return None;
        }
        Some(output.assume_init())
    }
}
fn inside(address: usize, base: usize, size: usize, needed: usize) -> bool {
    address >= base && needed <= size && address - base <= size - needed
}
unsafe fn append(head: *mut List, entry: *mut List) {
    unsafe {
        (*entry).previous = (*head).previous;
        (*entry).next = head;
        (*(*head).previous).next = entry;
        (*head).previous = entry;
    }
}
unsafe fn remove(entry: *mut List) {
    unsafe {
        (*(*entry).previous).next = (*entry).next;
        (*(*entry).next).previous = (*entry).previous;
    }
}
fn find_entry(head: usize, base: usize) -> Option<usize> {
    let mut link = read::<List>(head)?.next as usize;
    for _ in 0..4096 {
        if link == head {
            return None;
        }
        let entry = read::<LdrEntry>(link)?;
        if entry.base == base {
            return Some(link);
        }
        link = entry.load.next as usize;
    }
    None
}
fn name_hash(hash: HashName, name: Unicode) -> Option<u32> {
    if !name.length.is_multiple_of(2) || name.length > name.capacity {
        return None;
    }
    let mut text = vec![0u16; name.length as usize / 2];
    let mut copied = 0;
    unsafe {
        if ReadProcessMemory(
            GetCurrentProcess(),
            name.buffer.cast(),
            text.as_mut_ptr().cast(),
            name.length as usize,
            &mut copied,
        ) == 0
            || copied != name.length as usize
        {
            return None;
        }
        let local = Unicode {
            buffer: text.as_mut_ptr(),
            ..name
        };
        let mut value = 0;
        (hash(&local, 1, 0, &mut value) >= 0).then_some(value)
    }
}
fn find_tree(data: usize, size: usize, ntdll: usize) -> Option<*mut Tree> {
    let ntdll_entry = read::<LdrEntry>(ntdll)?;
    let mut root = ntdll + offset_of!(LdrEntry, base_node);
    let mut remaining = 128;
    loop {
        let parent = read::<Node>(root)?.parent & !7;
        if parent == 0 {
            break;
        }
        if remaining == 0 {
            return None;
        }
        remaining -= 1;
        root = parent;
    }
    let mut minimum = root;
    for _ in 0..128 {
        let next = read::<Node>(minimum)?.left as usize;
        if next == 0 {
            break;
        }
        minimum = next;
    }
    let mut found = None;
    for offset in (0..size.saturating_sub(size_of::<Tree>()) + 1).step_by(8) {
        let candidate = read::<Tree>(data + offset)?;
        if candidate.root as usize != root || candidate.minimum as usize != minimum {
            continue;
        }
        let mut node = root;
        let mut matched = false;
        for _ in 0..128 {
            if node == ntdll + offset_of!(LdrEntry, base_node) {
                matched = true;
                break;
            }
            if node == 0 {
                break;
            }
            let entry = read::<LdrEntry>(node.checked_sub(offset_of!(LdrEntry, base_node))?)?;
            node = if ntdll_entry.base < entry.base {
                entry.base_node.left
            } else {
                entry.base_node.right
            } as usize;
        }
        if !matched || found.is_some() {
            return None;
        }
        found = Some((data + offset) as *mut Tree);
    }
    found
}
fn valid_hash(table: usize, load_head: usize, hash: HashName) -> Option<()> {
    for bucket in 0..32 {
        let head = table + bucket * size_of::<List>();
        let sentinel = read::<List>(head)?;
        let mut link = sentinel.next as usize;
        let mut previous = head;
        let mut count = 0;
        while link != head {
            count += 1;
            if count > 4096 {
                return None;
            }
            let entry_address = link.checked_sub(offset_of!(LdrEntry, hash))?;
            let entry = read::<LdrEntry>(entry_address)?;
            if entry.hash.previous as usize != previous
                || find_entry(load_head, entry.base)? != entry_address
                || name_hash(hash, entry.name)? as usize & 31 != bucket
            {
                return None;
            }
            previous = link;
            link = entry.hash.next as usize;
        }
        if sentinel.previous as usize != previous {
            return None;
        }
    }
    Some(())
}
fn find_hash(data: usize, size: usize, ldr: usize, hash: HashName) -> Option<*mut List> {
    let init_head = ldr + 0x30;
    let mut link = read::<List>(init_head)?.next as usize;
    for _ in 0..4096 {
        if link == init_head {
            break;
        }
        let entry_address = link.checked_sub(offset_of!(LdrEntry, init))?;
        let entry = read::<LdrEntry>(entry_address)?;
        let bucket = entry.hash.next as usize;
        if inside(bucket, data, size, size_of::<List>())
            && read::<List>(bucket)?.next as usize == entry_address + offset_of!(LdrEntry, hash)
        {
            let value = name_hash(hash, entry.name)? as usize;
            let table = bucket.checked_sub((value & 31) * size_of::<List>())?;
            if inside(table, data, size, 32 * size_of::<List>())
                && valid_hash(table, ldr + 0x10, hash).is_some()
            {
                return Some(table as _);
            }
        }
        link = entry.init.next as usize;
    }
    None
}
fn headers(base: usize) -> Option<(usize, IMAGE_NT_HEADERS)> {
    if read::<u16>(base)? != 0x5a4d {
        return None;
    }
    let offset = read::<u32>(base + 0x3c)? as usize;
    let nt = read::<IMAGE_NT_HEADERS>(base.checked_add(offset)?)?;
    (nt.Signature == 0x4550).then_some((base + offset, nt))
}
fn sections(
    base: usize,
    nt_address: usize,
    nt: &IMAGE_NT_HEADERS,
) -> Option<Vec<(IMAGE_SECTION_HEADER, usize)>> {
    let mut result = Vec::new();
    for index in 0..nt.FileHeader.NumberOfSections as usize {
        let section = read::<IMAGE_SECTION_HEADER>(
            nt_address + size_of::<IMAGE_NT_HEADERS>() + index * size_of::<IMAGE_SECTION_HEADER>(),
        )?;
        result.push((section, base + section.VirtualAddress as usize));
    }
    Some(result)
}
fn find_images(base: usize, nt_address: usize, nt: &IMAGE_NT_HEADERS) -> Option<*mut ImageTable> {
    let exceptions = &nt.OptionalHeader.DataDirectory[3];
    let mut found = None;
    for (section, address) in sections(base, nt_address, nt)? {
        if &section.Name != b".mrdata\0" {
            continue;
        }
        let size = unsafe { *section.Misc.VirtualSize() } as usize;
        if size < size_of::<ImageTable>() {
            continue;
        }
        for offset in (0..=size - size_of::<ImageTable>()).step_by(8) {
            let candidate_address = address + offset;
            let head = read::<[u32; 4]>(candidate_address)?;
            if head[1] != 512 || head[0] == 0 || head[0] >= 512 || head[3] != 0 {
                continue;
            }
            let table = read::<ImageTable>(candidate_address)?;
            let first = table.entries[0];
            if first.base != base
                || first.image_size != nt.OptionalHeader.SizeOfImage
                || first.exceptions != base + exceptions.VirtualAddress as usize
                || first.exception_size != exceptions.Size
            {
                continue;
            }
            for index in 1..table.count as usize {
                let item = table.entries[index];
                let (_, image) = headers(item.base)?;
                if image.OptionalHeader.SizeOfImage != item.image_size
                    || index > 1 && table.entries[index - 1].base >= item.base
                {
                    return None;
                }
            }
            if found.is_some() {
                return None;
            }
            found = Some(candidate_address as _);
        }
    }
    found
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct RuntimeFunction {
    begin: u32,
    end: u32,
    unwind: u32,
}
#[cfg(target_arch = "x86_64")]
fn chains_to(base: usize, size: usize, mut function: RuntimeFunction, begin: u32) -> Option<bool> {
    for _ in 0..16 {
        let unwind = base + function.unwind as usize;
        if !inside(unwind, base, size, 4) {
            return None;
        }
        let bytes = read::<[u8; 4]>(unwind)?;
        if bytes[0] & 0x20 == 0 {
            return Some(false);
        }
        let parent = unwind + 4 + 2 * ((usize::from(bytes[2]) + 1) & !1);
        if !inside(parent, base, size, size_of::<RuntimeFunction>()) {
            return None;
        }
        function = read(parent)?;
        if function.begin == begin {
            return Some(true);
        }
    }
    Some(false)
}
#[cfg(target_arch = "x86_64")]
fn function_span(base: usize, size: usize, code: usize, limit: usize) -> Option<usize> {
    unsafe {
        let mut image_base = 0;
        let function = RtlLookupFunctionEntry(code as u64, &mut image_base, null_mut());
        let first = read::<RuntimeFunction>(function as usize)?;
        if image_base != base as u64 {
            return None;
        }
        let mut end = first.end as usize;
        while base + end - code < limit {
            let next = RtlLookupFunctionEntry((base + end) as u64, &mut image_base, null_mut());
            let Some(next) = read::<RuntimeFunction>(next as usize) else {
                break;
            };
            if image_base != base as u64
                || next.begin as usize != end
                || next.end as usize <= end
                || !chains_to(base, size, next, first.begin)?
            {
                break;
            }
            end = next.end as usize;
        }
        Some((base + end).checked_sub(code)?.min(limit))
    }
}
#[cfg(target_arch = "x86_64")]
fn relative(code: &[u8], base: usize, displacement: usize, end: usize) -> Option<usize> {
    let bytes: [u8; 4] = code.get(displacement..displacement + 4)?.try_into().ok()?;
    Some((base + end).wrapping_add_signed(i32::from_le_bytes(bytes) as isize))
}
#[cfg(target_arch = "x86_64")]
fn find_image_lock(
    base: usize,
    nt_address: usize,
    nt: &IMAGE_NT_HEADERS,
    table: *mut ImageTable,
) -> Option<*mut SRWLOCK> {
    unsafe {
        let wrapper = GetProcAddress(base as _, c"RtlPcToFileHeader".as_ptr().cast())? as usize;
        let shared =
            GetProcAddress(base as _, c"RtlAcquireSRWLockShared".as_ptr().cast())? as usize;
        let size = nt.OptionalHeader.SizeOfImage as usize;
        let wrapper_length = function_span(base, size, wrapper, 256)?;
        let mut found = None;
        for i in 0..wrapper_length.saturating_sub(4) {
            if read::<u8>(wrapper + i)? != 0xe8 {
                continue;
            }
            let target =
                (wrapper + i + 5).wrapping_add_signed(read::<i32>(wrapper + i + 1)? as isize);
            if !inside(target, base, size, 512) {
                continue;
            }
            let length = function_span(base, size, target, 1024)?;
            let mut code = vec![0u8; length];
            let mut copied = 0;
            if ReadProcessMemory(
                GetCurrentProcess(),
                target as _,
                code.as_mut_ptr().cast(),
                length,
                &mut copied,
            ) == 0
            {
                continue;
            }
            let reference = (0..length.saturating_sub(6)).find(|&j| {
                code[j] & 0xf8 == 0x48
                    && code[j + 2] & 0xc7 == 5
                    && (code[j + 1] == 0x8b || code[j + 1] == 0x8d)
                    && relative(&code, target, j + 3, j + 7).is_some_and(|address| {
                        inside(address, table as usize, size_of::<ImageTable>(), 1)
                    })
            });
            let Some(reference) = reference.filter(|&value| value != 0) else {
                continue;
            };
            for j in 0..reference.saturating_sub(8) {
                let is_cmpxchg = |k: usize| {
                    code[k] == 0xf0
                        && code[k + 1] & 0xf8 == 0x48
                        && code[k + 2] == 0x0f
                        && code[k + 3] == 0xb1
                        && code[k + 4] & 0xc7 == 5
                };
                if !is_cmpxchg(j) {
                    continue;
                }
                let lock = relative(&code, target, j + 5, j + 9)?;
                let writable = sections(base, nt_address, nt)?
                    .iter()
                    .any(|(section, start)| {
                        &section.Name == b".data\0\0\0"
                            && section.Characteristics & 0x80000000 != 0
                            && inside(
                                lock,
                                *start,
                                *section.Misc.VirtualSize() as usize,
                                size_of::<SRWLOCK>(),
                            )
                    });
                if lock & 7 != 0 || !writable {
                    continue;
                }
                if (reference..length.saturating_sub(8))
                    .any(|k| is_cmpxchg(k) && relative(&code, target, k + 5, k + 9) == Some(lock))
                {
                    if found.is_some() && found != Some(lock) {
                        return None;
                    }
                    found = Some(lock);
                }
            }
            for j in 0..reference.saturating_sub(6) {
                if code[j] & 0xf8 != 0x48 || code[j + 1] != 0x8d || code[j + 2] & 0xc7 != 5 {
                    continue;
                }
                let lock = relative(&code, target, j + 3, j + 7)?;
                if !inside(lock, base, size, size_of::<SRWLOCK>())
                    || lock & 7 != 0
                    || inside(lock, table as usize, size_of::<ImageTable>(), 1)
                {
                    continue;
                }
                let used = (j + 7..reference.saturating_sub(8)).any(|k| {
                    let inline = code[k] == 0xf0
                        && code[k + 1] == 0x48
                        && code[k + 2] == 0x0f
                        && code[k + 3] == 0xb1
                        && code[k + 4] & 0xc7 == 5
                        && relative(&code, target, k + 5, k + 9) == Some(lock);
                    let called = code[j] == 0x48
                        && code[j + 2] == 0x0d
                        && k - j <= 32
                        && code[k] == 0xe8
                        && relative(&code, target, k + 1, k + 5) == Some(shared);
                    inline || called
                });
                if used {
                    if found.is_some() && found != Some(lock) {
                        return None;
                    }
                    found = Some(lock);
                }
            }
        }
        found.map(|address| address as _)
    }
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
                next: ptr::addr_of_mut!((*entry).node_module),
                previous: ptr::addr_of_mut!((*entry).node_module),
            };
            (*entry).node_module = List {
                next: ptr::addr_of_mut!((*self.ddag.get()).modules),
                previous: ptr::addr_of_mut!((*self.ddag.get()).modules),
            };
            (*entry).ddag = self.ddag.get();
        }
    }

    unsafe fn change_image_table(&self, insert: bool) -> Result<(), u32> {
        unsafe {
            AcquireSRWLockExclusive(self.image_lock);
            let result = self.change_locked(insert);
            ReleaseSRWLockExclusive(self.image_lock);
            result
        }
    }
    unsafe fn change_locked(&self, insert: bool) -> Result<(), u32> {
        unsafe {
            let table = self.images;
            let previous = (*table).count as usize;
            if insert && previous >= (*table).capacity as usize {
                return Err(ERROR_NOT_ENOUGH_MEMORY);
            }
            let mut index = 1;
            while index < previous && (*table).entries[index].base < (*self.entry.get()).base {
                index += 1;
            }
            if !insert
                && (index == previous || (*table).entries[index].base != (*self.entry.get()).base)
            {
                return Err(ERROR_INVALID_DATA);
            }
            // Resolve all fallible inputs before changing page protection.
            let insertion = if insert {
                let (_, nt) = headers((*self.entry.get()).base).ok_or(ERROR_INVALID_DATA)?;
                let directory = nt.OptionalHeader.DataDirectory[3];
                Some(ImageEntry {
                    base: (*self.entry.get()).base,
                    image_size: (*self.entry.get()).image_size,
                    exceptions: (*self.entry.get()).base + directory.VirtualAddress as usize,
                    exception_size: directory.Size,
                })
            } else {
                None
            };
            let mut protection = 0;
            if VirtualProtect(
                table.cast(),
                size_of::<ImageTable>(),
                PAGE_READWRITE,
                &mut protection,
            ) == 0
            {
                return Err(GetLastError());
            }
            let entries = ptr::addr_of_mut!((*table).entries).cast::<ImageEntry>();
            let item;
            if let Some(insertion) = insertion {
                item = insertion;
                ptr::copy(entries.add(index), entries.add(index + 1), previous - index);
                entries.add(index).write(item);
                (*table).count += 1;
            } else {
                item = entries.add(index).read();
                ptr::copy(
                    entries.add(index + 1),
                    entries.add(index),
                    previous - index - 1,
                );
                (*table).count -= 1;
            }
            (*table).epoch = (*table).epoch.wrapping_add(1);
            let mut ignored = 0;
            if VirtualProtect(
                table.cast(),
                size_of::<ImageTable>(),
                protection,
                &mut ignored,
            ) == 0
            {
                let error = GetLastError();
                if insert {
                    ptr::copy(entries.add(index + 1), entries.add(index), previous - index);
                } else {
                    ptr::copy(
                        entries.add(index),
                        entries.add(index + 1),
                        previous - index - 1,
                    );
                    entries.add(index).write(item);
                }
                (*table).count = previous as u32;
                (*table).epoch = (*table).epoch.wrapping_add(1);
                VirtualProtect(
                    table.cast(),
                    size_of::<ImageTable>(),
                    protection,
                    &mut ignored,
                );
                return Err(error);
            }
            Ok(())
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
                self.change_image_table(false)?;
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
        let peb: usize;
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags, readonly));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("ldr {}, [x18, #0x60]", out(reg) peb, options(nostack, preserves_flags, readonly));
        let ldr = read::<usize>(peb + 0x18).ok_or(ERROR_NOT_SUPPORTED)?;
        let live_entry = find_entry(ldr + 0x10, ntdll as usize).ok_or(ERROR_NOT_SUPPORTED)?;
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
        let size = *section.Misc.VirtualSize() as usize;
        let tree = find_tree(*data, size, live_entry).ok_or(ERROR_NOT_SUPPORTED)?;
        let hash_table = find_hash(*data, size, ldr, hash).ok_or(ERROR_NOT_SUPPORTED)?;
        let images = find_images(ntdll as usize, nt_address, &native).ok_or(ERROR_NOT_SUPPORTED)?;
        let image_lock = find_image_lock(ntdll as usize, nt_address, &native, images)
            .ok_or(ERROR_NOT_SUPPORTED)?;
        let suffix = format!("-{:016X}.dll", base as usize);
        let mut module_name = name.to_vec();
        module_name.extend(suffix.encode_utf16());
        module_name.push(0);
        let mut virtual_path: Vec<_> = "\\Memory\\".encode_utf16().collect();
        virtual_path.extend(&module_name);
        let mut full_name = vec![0u16; 32768];
        let length = GetFullPathNameW(
            virtual_path.as_ptr(),
            full_name.len() as u32,
            full_name.as_mut_ptr(),
            null_mut(),
        );
        if length == 0 || length as usize >= full_name.len() {
            return Err(ERROR_FILENAME_EXCED_RANGE);
        }
        full_name.truncate(length as usize + 1);
        let registration = Box::new(Registration {
            entry: UnsafeCell::new(zeroed()),
            ddag: UnsafeCell::new(zeroed()),
            tree,
            images,
            image_lock,
            lock,
            unlock,
            remove: remove_node,
            name: module_name,
            full_name,
            registered: Cell::new(false),
        });
        let entry = registration.entry.get();
        (*entry).base = base as usize;
        (*entry).entry = if (*nt).OptionalHeader.AddressOfEntryPoint == 0 {
            0
        } else {
            base as usize + (*nt).OptionalHeader.AddressOfEntryPoint as usize
        };
        (*entry).image_size = (*nt).OptionalHeader.SizeOfImage;
        (*entry).full_name = Unicode {
            buffer: registration.full_name.as_ptr().cast_mut(),
            length: ((registration.full_name.len() - 1) * 2) as u16,
            capacity: (registration.full_name.len() * 2) as u16,
        };
        (*entry).name = Unicode {
            buffer: registration.name.as_ptr().cast_mut(),
            length: ((registration.name.len() - 1) * 2) as u16,
            capacity: (registration.name.len() * 2) as u16,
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
        registration.initialize_ddag();
        registration.change_image_table(true)?;
        (*registration.entry.get()).flags |= 0x200;
        let mut parent = null_mut();
        let mut node = (*tree).root;
        let mut right = false;
        while !node.is_null() {
            let current = (node as *mut u8)
                .sub(offset_of!(LdrEntry, base_node))
                .cast::<LdrEntry>();
            parent = node;
            right = base as usize > (*current).base;
            node = if right { (*node).right } else { (*node).left };
        }
        insert(
            tree,
            parent,
            u8::from(right),
            ptr::addr_of_mut!((*registration.entry.get()).base_node),
        );
        append(
            hash_table.add(((*registration.entry.get()).name_hash & 31) as usize),
            ptr::addr_of_mut!((*registration.entry.get()).hash),
        );
        append(
            (ldr + 0x10) as _,
            ptr::addr_of_mut!((*registration.entry.get()).load),
        );
        append(
            (ldr + 0x20) as _,
            ptr::addr_of_mut!((*registration.entry.get()).memory),
        );
        append(
            (ldr + 0x30) as _,
            ptr::addr_of_mut!((*registration.entry.get()).init),
        );
        registration.registered.set(true);
        Ok(registration)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            images: null_mut(),
            image_lock: null_mut(),
            lock,
            unlock,
            remove,
            name: Vec::new(),
            full_name: Vec::new(),
            registered: Cell::new(false),
        });
        unsafe {
            registration.initialize_ddag();
            let native_link = (*registration.ddag.get()).modules.next;
            registration.initialized();
            registration.initialized();
            assert_eq!(
                (*native_link).next,
                ptr::addr_of_mut!((*registration.ddag.get()).modules)
            );
            assert_ne!((*registration.entry.get()).flags & 0x80000, 0);
            assert_eq!((*registration.ddag.get()).count, 1);
        }
    }

    #[test]
    fn intrusive_lists_preserve_links_through_append_and_removal() {
        let mut head = List {
            next: null_mut(),
            previous: null_mut(),
        };
        let sentinel = ptr::from_mut(&mut head);
        unsafe {
            sentinel.write(List {
                next: sentinel,
                previous: sentinel,
            });
        }
        let mut first = List {
            next: null_mut(),
            previous: null_mut(),
        };
        let mut second = first;
        let first_ptr = ptr::from_mut(&mut first);
        let second_ptr = ptr::from_mut(&mut second);
        unsafe {
            append(sentinel, first_ptr);
            append(sentinel, second_ptr);
            assert_eq!((*sentinel).next, first_ptr);
            assert_eq!((*sentinel).previous, second_ptr);
            assert_eq!((*first_ptr).next, second_ptr);
            assert_eq!((*second_ptr).previous, first_ptr);
            remove(first_ptr);
            assert_eq!((*sentinel).next, second_ptr);
            assert_eq!((*second_ptr).previous, sentinel);
            remove(second_ptr);
            assert_eq!((*sentinel).next, sentinel);
            assert_eq!((*sentinel).previous, sentinel);
        }
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn relative_targets_and_ranges_are_checked() {
        let instruction = [0xe8, 0xfb, 0xff, 0xff, 0xff];
        assert_eq!(relative(&instruction, 0x1000, 1, 5), Some(0x1000));
        assert_eq!(relative(&instruction[..4], 0x1000, 1, 5), None);
        assert!(inside(0x1008, 0x1000, 16, 8));
        assert!(!inside(0x1009, 0x1000, 16, 8));
        assert!(!inside(usize::MAX, 0x1000, 16, 8));
    }
}
