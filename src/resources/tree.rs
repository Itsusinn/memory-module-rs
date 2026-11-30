// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
//! Bounded PE resource-tree parsing, independent of native memory and locale.
#![forbid(unsafe_code)]
use super::ResourceResult;
use std::cmp::Ordering;
use windows_sys::Win32::Foundation::*;

const FLAG: u32 = 1 << 31;
const DATA_ENTRY_SIZE: usize = 16;

pub(super) enum Key {
    Id(u16),
    Name(Vec<u16>),
}

pub(super) struct ResourceData<'a> {
    pub entry: &'a [u8; DATA_ENTRY_SIZE],
    pub rva: usize,
    pub size: usize,
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> ResourceResult<[u8; N]> {
    bytes
        .get(offset..)
        .and_then(|tail| tail.first_chunk())
        .copied()
        .ok_or(ERROR_BAD_EXE_FORMAT)
}

fn compare_name(
    tree: &[u8],
    offset: usize,
    key: &[u16],
    fold: &impl Fn(u16) -> u16,
) -> ResourceResult<Ordering> {
    let name = tree.get(offset..).ok_or(ERROR_BAD_EXE_FORMAT)?;
    let len = usize::from(u16::from_le_bytes(field(name, 0)?));
    let units = name.get(2..2 + len * 2).ok_or(ERROR_BAD_EXE_FORMAT)?;
    for (&left, right) in key.iter().zip(units.as_chunks::<2>().0) {
        let right = u16::from_le_bytes(*right);
        if left != right {
            // Match the CRT's case-insensitive resource-name ordering.
            let order = fold(left).cmp(&fold(right));
            if order != Ordering::Equal {
                return Ok(order);
            }
        }
    }
    Ok(key.len().cmp(&len))
}

fn lookup(
    tree: &[u8],
    offset: usize,
    key: &Key,
    missing: u32,
    fold: &impl Fn(u16) -> u16,
) -> ResourceResult<u32> {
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
                compare_name(tree, (value & !FLAG) as usize, name, fold)?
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

pub(super) fn find<'a>(
    tree: &'a [u8],
    name: &Key,
    typ: &Key,
    language: u16,
    fold: impl Fn(u16) -> u16,
) -> ResourceResult<ResourceData<'a>> {
    let types = subdirectory(lookup(tree, 0, typ, ERROR_RESOURCE_TYPE_NOT_FOUND, &fold)?)?;
    let languages = subdirectory(lookup(
        tree,
        types,
        name,
        ERROR_RESOURCE_NAME_NOT_FOUND,
        &fold,
    )?)?;
    let data = lookup(
        tree,
        languages,
        &Key::Id(language),
        ERROR_RESOURCE_LANG_NOT_FOUND,
        &fold,
    )?;
    if data & FLAG != 0 {
        return Err(ERROR_BAD_EXE_FORMAT);
    }
    let entry = tree
        .get(data as usize..)
        .and_then(|s| s.first_chunk::<DATA_ENTRY_SIZE>())
        .ok_or(ERROR_BAD_EXE_FORMAT)?;
    let rva = u32::from_le_bytes(field(entry, 0)?) as usize;
    let size = u32::from_le_bytes(field(entry, 4)?) as usize;
    Ok(ResourceData { entry, rva, size })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_metadata_is_borrowed_and_all_directory_levels_are_bounded() {
        let mut tree = [0u8; 88];
        for (offset, key, target) in [(0, 10u32, FLAG | 24), (24, 1, FLAG | 48), (48, 0x0409, 72)] {
            tree[offset + 14..offset + 16].copy_from_slice(&1u16.to_le_bytes());
            tree[offset + 16..offset + 20].copy_from_slice(&key.to_le_bytes());
            tree[offset + 20..offset + 24].copy_from_slice(&target.to_le_bytes());
        }
        tree[72..76].copy_from_slice(&0x1000u32.to_le_bytes());
        tree[76..80].copy_from_slice(&5u32.to_le_bytes());
        let data = find(&tree, &Key::Id(1), &Key::Id(10), 0xffff, |c| c).unwrap();
        assert_eq!((data.rva, data.size), (0x1000, 5));
        assert_eq!(data.entry.as_ptr(), tree[72..].as_ptr());
        for end in [15, 23, 39, 47, 63, 71, 87] {
            assert_eq!(
                find(&tree[..end], &Key::Id(1), &Key::Id(10), 0x0409, |c| c).err(),
                Some(ERROR_BAD_EXE_FORMAT)
            );
        }
        tree[68..72].copy_from_slice(&(FLAG | 72).to_le_bytes());
        assert_eq!(
            find(&tree, &Key::Id(1), &Key::Id(10), 0x0409, |c| c).err(),
            Some(ERROR_BAD_EXE_FORMAT)
        );
    }

    #[test]
    fn lookup_checks_entry_counts_and_language_fallback() {
        let mut tree = [0; 32];
        tree[14] = 2;
        tree[16..20].copy_from_slice(&0x0409u32.to_le_bytes());
        tree[20] = 40;
        tree[24..28].copy_from_slice(&0x040cu32.to_le_bytes());
        tree[28] = 60;
        let language =
            |tree: &[u8], id| lookup(tree, 0, &Key::Id(id), ERROR_RESOURCE_LANG_NOT_FOUND, &|c| c);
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
            lookup(tree, 0, &name, ERROR_RESOURCE_NAME_NOT_FOUND, &|c| c).and_then(subdirectory)
        };
        assert_eq!(find(&tree), Ok(32));
        let upper = Key::Name(vec![u16::from(b'A')]);
        assert_eq!(
            lookup(&tree, 0, &upper, ERROR_RESOURCE_NAME_NOT_FOUND, &|c| {
                u16::from((c as u8).to_ascii_lowercase())
            }),
            Ok(FLAG | 32)
        );
        assert_eq!(find(&tree[..27]), Err(ERROR_BAD_EXE_FORMAT));
        tree[23] = 0;
        assert_eq!(find(&tree), Err(ERROR_BAD_EXE_FORMAT));
        tree[19] = 0;
        assert_eq!(find(&tree), Err(ERROR_BAD_EXE_FORMAT));
    }
}
