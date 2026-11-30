// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, you can obtain one at https://mozilla.org/MPL/2.0/.
// Ported from MemoryModule, Copyright (C) 2004-2015 Joachim Bauch.
// Original export lookup portions Copyright (C) 2013 Thomas Heller.
//! Borrowed PE metadata, parsed with object before allocating executable memory.
#![forbid(unsafe_code)]
use super::LoadResult;
use object::{
    endian::LittleEndian as LE,
    read::{
        coff::SectionTable,
        pe::{ImageNtHeaders, ImageOptionalHeader, NativePeFile},
    },
};
use std::mem::size_of;
use windows_sys::Win32::Foundation::ERROR_BAD_EXE_FORMAT;
#[cfg(target_pointer_width = "32")]
use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_OPTIONAL_HEADER32 as IMAGE_OPTIONAL_HEADER;
#[cfg(target_pointer_width = "64")]
use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_OPTIONAL_HEADER64 as IMAGE_OPTIONAL_HEADER;

const fn machine() -> u16 {
    if cfg!(target_arch = "aarch64") {
        0xaa64
    } else if cfg!(target_arch = "x86_64") {
        0x8664
    } else {
        0x14c
    }
}

pub(super) struct PeFile<'a> {
    pub headers_offset: usize,
    pub headers_size: usize,
    pub image_size: usize,
    pub preferred_base: usize,
    pub sections: SectionTable<'a>,
}

impl<'a> PeFile<'a> {
    pub fn parse(bytes: &'a [u8]) -> LoadResult<Self> {
        let image = NativePeFile::parse(bytes).map_err(|_| ERROR_BAD_EXE_FORMAT)?;
        let header = image.nt_headers().file_header();
        let optional = image.nt_headers().optional_header();
        let headers_offset = image.dos_header().nt_headers_offset() as usize;
        let headers_size = optional.size_of_headers() as usize;
        let image_size = optional.size_of_image() as usize;
        let sections = image.section_table();
        let section_end = headers_offset
            .checked_add(size_of::<super::IMAGE_NT_HEADERS>())
            .and_then(|offset| {
                offset.checked_add(sections.len() * size_of::<object::pe::ImageSectionHeader>())
            })
            .ok_or(ERROR_BAD_EXE_FORMAT)?;
        if header.machine.get(LE) != object::pe::Machine(machine())
            || header.size_of_optional_header.get(LE) as usize != size_of::<IMAGE_OPTIONAL_HEADER>()
            || sections.is_empty()
            || !optional.section_alignment().is_power_of_two()
            || image_size == 0
            || headers_size > image_size
            || headers_size > bytes.len()
            || section_end > headers_size
        {
            return Err(ERROR_BAD_EXE_FORMAT);
        }
        Ok(Self {
            headers_offset,
            headers_size,
            image_size,
            preferred_base: optional.image_base() as usize,
            sections,
        })
    }

    pub fn mapped_size(&self, page: usize) -> LoadResult<usize> {
        if !page.is_power_of_two() {
            return Err(ERROR_BAD_EXE_FORMAT);
        }
        let size = self
            .image_size
            .checked_add(page - 1)
            .ok_or(ERROR_BAD_EXE_FORMAT)?
            & !(page - 1);
        if size > isize::MAX as usize {
            return Err(ERROR_BAD_EXE_FORMAT);
        }
        Ok(size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::IMAGE_NT_HEADERS;
    use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_SECTION_HEADER;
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
        image[120..124].copy_from_slice(&4096u32.to_le_bytes());
        image[144..148].copy_from_slice(&4096u32.to_le_bytes());
        image[148..152].copy_from_slice(&512u32.to_le_bytes());
        assert_eq!(PeFile::parse(image).unwrap().sections.len(), 1);
        let minimum = 64 + size_of::<IMAGE_NT_HEADERS>() + size_of::<IMAGE_SECTION_HEADER>();
        assert!(PeFile::parse(&image[..minimum - 1]).is_err());
        image[68..70].copy_from_slice(&0xffffu16.to_le_bytes());
        assert!(PeFile::parse(image).is_err());
        assert!(PeFile::parse(&[]).is_err());
    }
}
