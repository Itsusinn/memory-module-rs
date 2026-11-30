// Adapted from MemoryModulePP, commit 588b48ebc728bb24438d2db71cf2747454593bdb.
// See LICENSE-MIT for the original MIT license.
//! Read-only discovery and validation of native loader structures.
use super::IMAGE_NT_HEADERS;
use super::{
    layout::*,
    memory::{inside, read, read_slice},
};
use std::mem::{offset_of, size_of};
use windows_sys::Win32::{
    Foundation::UNICODE_STRING as Unicode,
    System::{
        Diagnostics::Debug::IMAGE_SECTION_HEADER,
        Kernel::{LIST_ENTRY as List, RTL_BALANCED_NODE as Node},
    },
};
pub(super) fn find_entry(head: usize, base: usize) -> Option<usize> {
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
pub(super) fn name_hash(hash: HashName, name: Unicode) -> Option<u32> {
    if !name.Length.is_multiple_of(2) || name.Length > name.MaximumLength {
        return None;
    }
    let mut text = vec![0u16; name.Length as usize / 2];
    read_slice(name.Buffer as usize, &mut text)?;
    unsafe {
        let local = Unicode {
            Buffer: text.as_mut_ptr(),
            ..name
        };
        let mut value = 0;
        (hash(&local, 1, 0, &mut value) >= 0).then_some(value)
    }
}
pub(super) fn find_tree(data: usize, size: usize, ntdll: usize) -> Option<*mut Tree> {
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
pub(super) fn find_hash(data: usize, size: usize, ldr: usize, hash: HashName) -> Option<*mut List> {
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
pub(super) fn headers(base: usize) -> Option<(usize, IMAGE_NT_HEADERS)> {
    if read::<u16>(base)? != 0x5a4d {
        return None;
    }
    let offset = read::<u32>(base + 0x3c)? as usize;
    let nt = read::<IMAGE_NT_HEADERS>(base.checked_add(offset)?)?;
    (nt.Signature == 0x4550).then_some((base + offset, nt))
}
pub(super) fn sections(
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
pub(super) fn image_entry(base: usize, nt: &IMAGE_NT_HEADERS) -> Option<ImageEntry> {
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

pub(super) fn find_images(
    base: usize,
    nt_address: usize,
    nt: &IMAGE_NT_HEADERS,
) -> Option<*mut ImageTable> {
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
