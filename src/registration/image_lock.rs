// Adapted from MemoryModulePP, commit 588b48ebc728bb24438d2db71cf2747454593bdb.
// See LICENSE-MIT for the original MIT license.
//! Locate the image-table lock using architecture-specific instruction decoders.
#[cfg(target_arch = "aarch64")]
use super::arm64;
#[cfg(target_pointer_width = "64")]
use super::memory::read;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use super::memory::read_bytes as code_bytes;
use super::{IMAGE_NT_HEADERS, discovery::sections, layout::*, memory::inside};
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use iced_x86::{Decoder, DecoderError, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::mem::size_of;
#[cfg(target_pointer_width = "64")]
use std::ptr::null_mut;
#[cfg(target_pointer_width = "64")]
use windows_sys::Win32::System::Diagnostics::Debug::RtlLookupFunctionEntry;
use windows_sys::Win32::System::{LibraryLoader::GetProcAddress, Threading::SRWLOCK};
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
pub(super) fn find_image_lock(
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
pub(super) fn memory_address(instruction: &Instruction) -> Option<usize> {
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
pub(super) fn lock_memory(code: &[Instruction], index: usize) -> Option<usize> {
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
pub(super) fn call_target(instruction: &Instruction) -> Option<usize> {
    (instruction.mnemonic() == Mnemonic::Call
        && matches!(
            instruction.op0_kind(),
            OpKind::NearBranch32 | OpKind::NearBranch64
        ))
    .then(|| instruction.near_branch_target() as usize)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(super) fn lock_argument(code: &[Instruction], call: usize) -> Option<usize> {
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
pub(super) fn find_image_lock(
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
