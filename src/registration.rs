// Adapted from MemoryModulePP, commit 588b48ebc728bb24438d2db71cf2747454593bdb.
// See LICENSE-MIT for the original MIT license.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use iced_x86::{Decoder, DecoderError, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::{
    cell::{Cell, UnsafeCell},
    mem::{MaybeUninit, offset_of, size_of, zeroed},
    ptr::{self, null_mut},
};
use windows_sys::Win32::Foundation::UNICODE_STRING as Unicode;
#[cfg(target_pointer_width = "32")]
use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_NT_HEADERS32 as IMAGE_NT_HEADERS;
#[cfg(target_pointer_width = "64")]
use windows_sys::Win32::System::Diagnostics::Debug::{
    IMAGE_NT_HEADERS64 as IMAGE_NT_HEADERS, RtlLookupFunctionEntry,
};
use windows_sys::Win32::{
    Foundation::*,
    Storage::FileSystem::GetFullPathNameW,
    System::{
        Diagnostics::Debug::{IMAGE_SECTION_HEADER, ReadProcessMemory},
        Kernel::{LIST_ENTRY as List, RTL_BALANCED_NODE as Node},
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
        Memory::{PAGE_READWRITE, VirtualProtect},
        SystemInformation::{GetSystemTimeAsFileTime, OSVERSIONINFOW},
        Threading::{AcquireSRWLockExclusive, GetCurrentProcess, ReleaseSRWLockExclusive, SRWLOCK},
    },
};

#[cfg(any(target_arch = "aarch64", test))]
mod arm64;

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
                            unsafe { section.Misc.VirtualSize } as usize,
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
struct Tree {
    root: *mut Node,
    minimum: *mut Node,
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
    assert!(
        offset_of!(LdrEntry, base)
            == if cfg!(target_pointer_width = "64") {
                0x30
            } else {
                0x18
            }
    );
    assert!(
        offset_of!(LdrEntry, hash)
            == if cfg!(target_pointer_width = "64") {
                0x70
            } else {
                0x3c
            }
    );
    assert!(
        offset_of!(LdrEntry, ddag)
            == if cfg!(target_pointer_width = "64") {
                0x98
            } else {
                0x50
            }
    );
    assert!(
        offset_of!(LdrEntry, base_node)
            == if cfg!(target_pointer_width = "64") {
                0xc8
            } else {
                0x68
            }
    );
    assert!(
        offset_of!(LdrEntry, name_hash)
            == if cfg!(target_pointer_width = "64") {
                0x108
            } else {
                0x90
            }
    );
    assert!(
        offset_of!(LdrEntry, references)
            == if cfg!(target_pointer_width = "64") {
                0x114
            } else {
                0x9c
            }
    );
    assert!(
        offset_of!(LdrEntry, checksum)
            == if cfg!(target_pointer_width = "64") {
                0x120
            } else {
                0xa8
            }
    );
    assert!(
        offset_of!(Ddag, state)
            == if cfg!(target_pointer_width = "64") {
                0x38
            } else {
                0x20
            }
    );
    assert!(
        size_of::<ImageEntry>()
            == if cfg!(target_pointer_width = "64") {
                24
            } else {
                16
            }
    );
};

fn load_head(ldr: usize) -> usize {
    ldr + 8 + size_of::<usize>()
}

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
        (*entry).Blink = (*head).Blink;
        (*entry).Flink = head;
        (*(*head).Blink).Flink = entry;
        (*head).Blink = entry;
    }
}
unsafe fn remove(entry: *mut List) {
    unsafe {
        (*(*entry).Blink).Flink = (*entry).Flink;
        (*(*entry).Flink).Blink = (*entry).Blink;
    }
}
fn find_entry(head: usize, base: usize) -> Option<usize> {
    let mut link = read::<List>(head)?.Flink as usize;
    for _ in 0..4096 {
        if link == head {
            return None;
        }
        let entry = read::<LdrEntry>(link)?;
        if entry.base == base {
            return Some(link);
        }
        link = entry.load.Flink as usize;
    }
    None
}
fn name_hash(hash: HashName, name: Unicode) -> Option<u32> {
    if !name.Length.is_multiple_of(2) || name.Length > name.MaximumLength {
        return None;
    }
    let mut text = vec![0u16; name.Length as usize / 2];
    let mut copied = 0;
    unsafe {
        if ReadProcessMemory(
            GetCurrentProcess(),
            name.Buffer.cast(),
            text.as_mut_ptr().cast(),
            name.Length as usize,
            &mut copied,
        ) == 0
            || copied != name.Length as usize
        {
            return None;
        }
        let local = Unicode {
            Buffer: text.as_mut_ptr(),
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
        let parent = unsafe { read::<Node>(root)?.Anonymous2.ParentValue } & !7;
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
        let next = unsafe { read::<Node>(minimum)?.Anonymous1.Anonymous.Left } as usize;
        if next == 0 {
            break;
        }
        minimum = next;
    }
    let mut found = None;
    for offset in (0..size.saturating_sub(size_of::<Tree>()) + 1).step_by(size_of::<usize>()) {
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
                unsafe { entry.base_node.Anonymous1.Anonymous.Left }
            } else {
                unsafe { entry.base_node.Anonymous1.Anonymous.Right }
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
        let mut link = sentinel.Flink as usize;
        let mut previous = head;
        let mut count = 0;
        while link != head {
            count += 1;
            if count > 4096 {
                return None;
            }
            let entry_address = link.checked_sub(offset_of!(LdrEntry, hash))?;
            let entry = read::<LdrEntry>(entry_address)?;
            if entry.hash.Blink as usize != previous
                || find_entry(load_head, entry.base)? != entry_address
                || name_hash(hash, entry.name)? as usize & 31 != bucket
            {
                return None;
            }
            previous = link;
            link = entry.hash.Flink as usize;
        }
        if sentinel.Blink as usize != previous {
            return None;
        }
    }
    Some(())
}
fn find_hash(data: usize, size: usize, ldr: usize, hash: HashName) -> Option<*mut List> {
    let init_head = load_head(ldr) + 2 * size_of::<List>();
    let mut link = read::<List>(init_head)?.Flink as usize;
    for _ in 0..4096 {
        if link == init_head {
            break;
        }
        let entry_address = link.checked_sub(offset_of!(LdrEntry, init))?;
        let entry = read::<LdrEntry>(entry_address)?;
        let bucket = entry.hash.Flink as usize;
        if inside(bucket, data, size, size_of::<List>())
            && read::<List>(bucket)?.Flink as usize == entry_address + offset_of!(LdrEntry, hash)
        {
            let value = name_hash(hash, entry.name)? as usize;
            let table = bucket.checked_sub((value & 31) * size_of::<List>())?;
            if inside(table, data, size, 32 * size_of::<List>())
                && valid_hash(table, load_head(ldr), hash).is_some()
            {
                return Some(table as _);
            }
        }
        link = entry.init.Flink as usize;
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
fn image_entry(base: usize, nt: &IMAGE_NT_HEADERS) -> Option<ImageEntry> {
    #[cfg(target_arch = "x86")]
    let (exceptions, exception_size) = {
        use windows_sys::Win32::System::Diagnostics::Debug::EncodeSystemPointer;
        let mut table = 0usize;
        let mut count = 0u32;
        if nt.OptionalHeader.DllCharacteristics & 0x400 != 0 {
            table = usize::MAX;
            count = u32::MAX;
        } else {
            let config = nt.OptionalHeader.DataDirectory[10].VirtualAddress as usize;
            if config != 0 {
                let size = nt.OptionalHeader.SizeOfImage as usize;
                let address = base.checked_add(config)?;
                if !inside(address, base, size, 4) {
                    return None;
                }
                if read::<u32>(address)? >= 72 {
                    if !inside(address, base, size, 72) {
                        return None;
                    }
                    table = read::<u32>(address + 64)? as usize;
                    count = read::<u32>(address + 68)?;
                    if (table != 0 || count != 0)
                        && !inside(table, base, size, (count as usize).checked_mul(4)?)
                    {
                        return None;
                    }
                }
            }
        }
        (unsafe { EncodeSystemPointer(table as _) } as usize, count)
    };
    #[cfg(not(target_arch = "x86"))]
    let (exceptions, exception_size) = {
        let directory = nt.OptionalHeader.DataDirectory[3];
        (
            base.checked_add(directory.VirtualAddress as usize)?,
            directory.Size,
        )
    };
    Some(ImageEntry {
        exceptions,
        base,
        image_size: nt.OptionalHeader.SizeOfImage,
        exception_size,
    })
}

fn find_images(base: usize, nt_address: usize, nt: &IMAGE_NT_HEADERS) -> Option<*mut ImageTable> {
    let expected = image_entry(base, nt)?;
    // The reserved ntdll entry keeps its SEH pointer decoded. Other x86
    // entries use the system pointer encoding.
    #[cfg(target_arch = "x86")]
    let expected = ImageEntry {
        exceptions: unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::DecodeSystemPointer(
                expected.exceptions as _,
            )
        } as usize,
        ..expected
    };
    let mut found = None;
    for (section, address) in sections(base, nt_address, nt)? {
        if &section.Name != b".mrdata\0" {
            continue;
        }
        let size = unsafe { section.Misc.VirtualSize } as usize;

        if size < size_of::<ImageTable>() {
            continue;
        }
        for offset in (0..=size - size_of::<ImageTable>()).step_by(size_of::<usize>()) {
            let candidate_address = address + offset;
            let head = read::<[u32; 4]>(candidate_address)?;
            if head[1] != 512 || head[0] == 0 || head[0] >= 512 || head[3] != 0 {
                continue;
            }
            let table = read::<ImageTable>(candidate_address)?;
            let first = table.entries[0];
            if first.base != base
                || first.image_size != nt.OptionalHeader.SizeOfImage
                || first.exceptions != expected.exceptions
                || first.exception_size != expected.exception_size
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
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn code_bytes(address: usize, length: usize) -> Option<Vec<u8>> {
    let mut bytes = vec![0u8; length];
    let mut count = 0;
    let result = unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            address as _,
            bytes.as_mut_ptr().cast(),
            length,
            &mut count,
        )
    };
    (result != 0 && count == length).then_some(bytes)
}

#[cfg(target_arch = "x86")]
fn function_span(base: usize, size: usize, address: usize, limit: usize) -> Option<usize> {
    if !inside(address, base, size, 1) {
        return None;
    }
    let code = code_bytes(address, limit.min(base + size - address))?;
    for instruction in Decoder::with_ip(32, &code, address as u64, DecoderOptions::NONE) {
        if instruction.is_invalid() {
            return None;
        }
        if instruction.mnemonic() == Mnemonic::Ret {
            return Some(instruction.next_ip() as usize - address);
        }
    }
    None
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn instructions(address: usize, length: usize) -> Option<Vec<Instruction>> {
    let bytes = code_bytes(address, length)?;
    let mut decoder = Decoder::with_ip(usize::BITS, &bytes, address as u64, DecoderOptions::NONE);
    let mut code = Vec::new();
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return (decoder.last_error() == DecoderError::NoMoreBytes).then_some(code);
        }
        code.push(instruction);
    }
    Some(code)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn memory_address(instruction: &Instruction) -> Option<usize> {
    if instruction.op0_kind() != OpKind::Memory && instruction.op1_kind() != OpKind::Memory {
        return None;
    }
    if instruction.is_ip_rel_memory_operand() {
        Some(instruction.ip_rel_memory_address() as usize)
    } else if instruction.memory_base() == Register::None
        && instruction.memory_index() == Register::None
    {
        Some(instruction.memory_displacement64() as usize)
    } else {
        None
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn lock_memory(code: &[Instruction], index: usize) -> Option<usize> {
    let memory = &code[index];
    if let Some(address) = memory_address(memory) {
        return Some(address);
    }
    let register = memory.memory_base();
    if register == Register::None || memory.memory_index() != Register::None {
        return None;
    }
    // Some x86 builds release the shared lock through [reg] after loading its
    // absolute address. Only follow a short, straight-line initialization.
    for instruction in code[..index].iter().rev().take(8) {
        if instruction.op0_kind() == OpKind::Register && instruction.op0_register() == register {
            let address = match (instruction.mnemonic(), instruction.op1_kind()) {
                (Mnemonic::Mov, OpKind::Immediate32) => instruction.immediate32() as usize,
                (Mnemonic::Mov, OpKind::Immediate64) => instruction.immediate64() as usize,
                (Mnemonic::Lea, OpKind::Memory) => memory_address(instruction)?,
                _ => return None,
            };
            return Some(address.wrapping_add(memory.memory_displacement64() as usize));
        }
        if !matches!(
            instruction.mnemonic(),
            Mnemonic::Mov
                | Mnemonic::Lea
                | Mnemonic::Nop
                | Mnemonic::Xor
                | Mnemonic::Test
                | Mnemonic::Cmp
        ) {
            return None;
        }
    }
    None
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn call_target(instruction: &Instruction) -> Option<usize> {
    (instruction.mnemonic() == Mnemonic::Call
        && matches!(
            instruction.op0_kind(),
            OpKind::NearBranch32 | OpKind::NearBranch64
        ))
    .then(|| instruction.near_branch_target() as usize)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn lock_argument(code: &[Instruction], call: usize) -> Option<usize> {
    #[cfg(target_arch = "x86")]
    {
        let push = code.get(call.checked_sub(1)?)?;
        (push.mnemonic() == Mnemonic::Push && push.op0_kind() == OpKind::Immediate32)
            .then(|| push.immediate32() as usize)
    }
    #[cfg(target_arch = "x86_64")]
    {
        code[..call]
            .iter()
            .rev()
            .take_while(|instruction| {
                code[call].ip() - instruction.ip() <= 32 && instruction.mnemonic() != Mnemonic::Call
            })
            .find(|instruction| instruction.op0_register() == Register::RCX)
            .filter(|instruction| instruction.mnemonic() == Mnemonic::Lea)
            .and_then(memory_address)
    }
}

#[cfg(target_arch = "x86")]
fn called_lock(
    base: usize,
    size: usize,
    instruction: &Instruction,
    function: usize,
) -> Option<usize> {
    let target = call_target(instruction).filter(|&address| inside(address, base, size, 1))?;
    let code =
        function_span(base, size, target, 64).and_then(|length| instructions(target, length))?;
    let call = code
        .iter()
        .position(|instruction| call_target(instruction) == Some(function))?;
    lock_argument(&code, call)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn find_image_lock(
    base: usize,
    nt_address: usize,
    nt: &IMAGE_NT_HEADERS,
    table: *mut ImageTable,
) -> Option<*mut SRWLOCK> {
    let export =
        |name| unsafe { GetProcAddress(base as _, name).map(|function| function as usize) };
    let wrapper = export(c"RtlPcToFileHeader".as_ptr().cast())?;
    let shared = export(c"RtlAcquireSRWLockShared".as_ptr().cast())?;
    let release = export(c"RtlReleaseSRWLockShared".as_ptr().cast())?;
    let size = nt.OptionalHeader.SizeOfImage as usize;
    let sections = sections(base, nt_address, nt)?;
    let valid_lock = |address: usize| {
        address.is_multiple_of(size_of::<SRWLOCK>())
            && !inside(address, table as usize, size_of::<ImageTable>(), 1)
            && sections.iter().any(|(section, start)| {
                &section.Name == b".data\0\0\0"
                    && section.Characteristics & 0x80000000 != 0
                    && inside(
                        address,
                        *start,
                        unsafe { section.Misc.VirtualSize } as usize,
                        size_of::<SRWLOCK>(),
                    )
            })
    };
    let length = function_span(base, size, wrapper, 256)?;

    let wrapper_code = instructions(wrapper, length)?;
    let mut found = None;
    for target in wrapper_code.iter().filter_map(call_target) {
        if !inside(target, base, size, 1) {
            continue;
        }

        let Some(length) = function_span(base, size, target, 1024) else {
            continue;
        };
        let Some(code) = instructions(target, length) else {
            continue;
        };
        let Some(reference) = code.iter().position(|instruction| {
            memory_address(instruction)
                .is_some_and(|address| inside(address, table as usize, size_of::<ImageTable>(), 1))
        }) else {
            continue;
        };

        for (index, instruction) in code[..reference].iter().enumerate() {
            let inline =
                instruction.mnemonic() == Mnemonic::Cmpxchg && instruction.has_lock_prefix();
            let mut candidate = if inline {
                lock_memory(&code, index)
            } else {
                None
            };
            if call_target(instruction) == Some(shared) {
                candidate = lock_argument(&code, index);
            }
            #[cfg(target_arch = "x86")]
            {
                candidate = candidate.or_else(|| called_lock(base, size, instruction, shared));
            }

            let Some(lock) = candidate.filter(|&address| valid_lock(address)) else {
                continue;
            };
            let mut released = false;
            for (offset, instruction) in code[reference + 1..].iter().enumerate() {
                let index = reference + 1 + offset;
                released |= instruction.mnemonic() == Mnemonic::Cmpxchg
                    && instruction.has_lock_prefix()
                    && lock_memory(&code, index) == Some(lock);
                released |= call_target(instruction) == Some(release)
                    && lock_argument(&code, index) == Some(lock);
                #[cfg(target_arch = "x86")]
                {
                    released |= called_lock(base, size, instruction, release) == Some(lock);
                }
            }

            if released {
                if found.is_some() && found != Some(lock) {
                    return None;
                }
                found = Some(lock);
            }
        }
    }
    found.map(|address| address as _)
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
                Some(image_entry((*self.entry.get()).base, &nt).ok_or(ERROR_INVALID_DATA)?)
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
            Buffer: registration.full_name.as_ptr().cast_mut(),
            Length: ((registration.full_name.len() - 1) * 2) as u16,
            MaximumLength: (registration.full_name.len() * 2) as u16,
        };
        (*entry).name = Unicode {
            Buffer: registration.name.as_ptr().cast_mut(),
            Length: ((registration.name.len() - 1) * 2) as u16,
            MaximumLength: (registration.name.len() * 2) as u16,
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
            node = if right {
                (*node).Anonymous1.Anonymous.Right
            } else {
                (*node).Anonymous1.Anonymous.Left
            };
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
            (load_head(ldr)) as _,
            ptr::addr_of_mut!((*registration.entry.get()).load),
        );
        append(
            (load_head(ldr) + size_of::<List>()) as _,
            ptr::addr_of_mut!((*registration.entry.get()).memory),
        );
        append(
            (load_head(ldr) + 2 * size_of::<List>()) as _,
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
}
