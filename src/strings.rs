// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Based on the string resource API in Joachim Bauch's MemoryModule.

use crate::{HMEMORYMODULE, MemoryFindResourceEx, MemoryLoadResource, MemorySizeofResource};
use std::slice;
use winapi::ctypes::{c_char, c_int};
use winapi::shared::minwindef::{UINT, WORD};
use winapi::shared::ntdef::{LPCSTR, LPTSTR};
use winapi::shared::winerror::{ERROR_NO_UNICODE_TRANSLATION, ERROR_RESOURCE_NAME_NOT_FOUND};
use winapi::um::errhandlingapi::SetLastError;

const RT_STRING: LPCSTR = 6 as LPCSTR;
const STRINGS_PER_BLOCK: UINT = 16;

/// Load a string resource using the current thread's language.
///
/// # Safety
/// The module must be live and contain valid resource metadata. If the
/// capacity is positive, the buffer must be writable for that many bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn MemoryLoadString(
    module: HMEMORYMODULE,
    id: UINT,
    buffer: LPTSTR,
    max_size: c_int,
) -> c_int {
    unsafe { MemoryLoadStringEx(module, id, buffer, max_size, 0) }
}

/// Load a string resource with a given language.
///
/// Returns the bytes written, excluding any trailing NUL. When the converted
/// text fills the buffer, the result has no trailing NUL.
///
/// # Safety
/// The module must be live and contain valid resource metadata. If the
/// capacity is positive, the buffer must be writable for that many bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn MemoryLoadStringEx(
    module: HMEMORYMODULE,
    id: UINT,
    buffer: LPTSTR,
    max_size: c_int,
    language: WORD,
) -> c_int {
    if max_size <= 0 {
        return 0;
    }

    let block_id = (id / STRINGS_PER_BLOCK + 1) as usize;
    if block_id > usize::from(WORD::MAX) {
        unsafe {
            buffer.write(0);
            SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND);
        }
        return 0;
    }
    let resource = unsafe { MemoryFindResourceEx(module, block_id as LPCSTR, RT_STRING, language) };
    if resource.is_null() {
        unsafe { buffer.write(0) };
        return 0;
    }
    let size = unsafe { MemorySizeofResource(module, resource) } as usize;
    let data = unsafe { MemoryLoadResource(module, resource) }.cast::<u8>();
    if data.is_null() || size > isize::MAX as usize {
        unsafe {
            buffer.write(0);
            SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND);
        }
        return 0;
    }
    // The resource handle describes bytes in the live module. Parsing uses
    // byte offsets so the resource can be read without alignment assumptions.
    let bytes = unsafe { slice::from_raw_parts(data, size) };
    let slot = (id % STRINGS_PER_BLOCK) as usize;
    let Some(text) = string_at(bytes, slot).filter(|value| !value.is_empty()) else {
        unsafe {
            buffer.write(0);
            SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND);
        }
        return 0;
    };

    unsafe { copy_to_ansi_buffer(text, buffer.cast(), max_size as usize) }
}

fn string_at(mut bytes: &[u8], slot: usize) -> Option<&[u8]> {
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

unsafe fn copy_to_ansi_buffer(text: &[u8], buffer: *mut c_char, capacity: usize) -> c_int {
    let mut wide: Vec<_> = text
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    wide.push(0);
    // Keep the existing CRT locale conversion, with a terminated source that
    // cannot read into the next entry in the resource block.
    let written = unsafe { libc::wcstombs(buffer, wide.as_ptr(), capacity) };
    if written == usize::MAX {
        unsafe {
            buffer.write(0);
            SetLastError(ERROR_NO_UNICODE_TRANSLATION);
        }
        return 0;
    }
    if written < capacity {
        unsafe { buffer.add(written).write(0) };
    }
    written as c_int
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_slots_are_length_prefixed_and_bounded() {
        let block = b"\x01\x00a\x00\x00\x00\x02\x00b\x00c\x00";
        assert_eq!(string_at(block, 0), Some(&b"a\x00"[..]));
        assert_eq!(string_at(block, 1), Some(&[][..]));
        assert_eq!(string_at(block, 2), Some(&b"b\x00c\x00"[..]));
        assert_eq!(string_at(block, 3), None);
        assert_eq!(string_at(&block[..9], 2), None);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Windows CRT wcstombs requires a native test")]
    fn ansi_buffer_respects_capacity_and_terminates_when_text_fits() {
        let text = b"a\x00b\x00";
        let mut output = [b'!' as c_char; 4];
        assert_eq!(
            unsafe { copy_to_ansi_buffer(text, output.as_mut_ptr(), 2) },
            2
        );
        assert_eq!(output.map(|byte| byte as u8), *b"ab!!");
        assert_eq!(
            unsafe { copy_to_ansi_buffer(text, output.as_mut_ptr(), 3) },
            2
        );
        assert_eq!(output.map(|byte| byte as u8), *b"ab\0!");
    }
}
