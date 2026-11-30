// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
//! Shared string-resource indexing and UTF-16 decoding.
#![forbid(unsafe_code)]
use windows_sys::Win32::Foundation::ERROR_RESOURCE_NAME_NOT_FOUND;

pub(crate) fn location(id: u32) -> Result<(u16, usize), u32> {
    let block = u16::try_from(id / 16 + 1).map_err(|_| ERROR_RESOURCE_NAME_NOT_FOUND)?;
    Ok((block, (id % 16) as usize))
}

pub(crate) fn utf16_units(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
}

pub(crate) fn string_at(mut bytes: &[u8], slot: usize) -> Option<&[u8]> {
    for index in 0..=slot {
        let (length, contents) = bytes.split_first_chunk::<2>()?;
        let byte_count = usize::from(u16::from_le_bytes(*length)) * 2;
        let text = contents.get(..byte_count)?;
        if index == slot {
            return Some(text);
        }
        bytes = &contents[byte_count..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_ids_respect_block_and_slot_limits() {
        assert_eq!(location(0), Ok((1, 0)));
        assert_eq!(location(15), Ok((1, 15)));
        assert_eq!(location(16), Ok((2, 0)));
        assert_eq!(location(65535 * 16 - 1), Ok((65535, 15)));
        assert_eq!(location(65535 * 16), Err(ERROR_RESOURCE_NAME_NOT_FOUND));
        assert_eq!(location(u32::MAX), Err(ERROR_RESOURCE_NAME_NOT_FOUND));
    }

    #[test]
    fn string_slots_are_length_prefixed_and_bounded() {
        let block = b"\x01\x00a\x00\x00\x00\x02\x00b\x00c\x00";
        assert_eq!(string_at(block, 0), Some(&b"a\x00"[..]));
        assert_eq!(string_at(block, 1), Some(&[][..]));
        assert_eq!(string_at(block, 2), Some(&b"b\x00c\x00"[..]));
        assert_eq!(string_at(block, 3), None);
        assert_eq!(string_at(&block[..9], 2), None);
    }
}
