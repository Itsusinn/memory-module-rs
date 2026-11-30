// Adapted from the Windows ARM64 instruction and unwind formats.
// This file is subject to MPL-2.0. See LICENSE.

fn signed(value: u32, bits: u32) -> isize {
    ((value as i32) << (32 - bits) >> (32 - bits)) as isize
}

pub(super) fn branch(instruction: u32, pc: usize) -> Option<usize> {
    (instruction & 0xfc00_0000 == 0x9400_0000)
        .then(|| pc.wrapping_add_signed(signed(instruction & 0x03ff_ffff, 26) * 4))
}

pub(super) fn address(adrp: u32, add: u32, pc: usize) -> Option<(u32, usize)> {
    if adrp & 0x9f00_0000 != 0x9000_0000
        || add & 0xffc0_0000 != 0x9100_0000
        || (add >> 5) & 31 != adrp & 31
    {
        return None;
    }
    let displacement = ((adrp >> 29) & 3) | ((adrp >> 5) & 0x7ffff) << 2;
    let page = (pc & !0xfff).wrapping_add_signed(signed(displacement, 21) * 4096);
    Some((add & 31, page.wrapping_add(((add >> 10) & 0xfff) as usize)))
}

pub(super) fn acquire(code: &[u32], register: u32) -> bool {
    let Some([value, zero, cas]) = code.first_chunk::<3>() else {
        return false;
    };
    // MOVZ xT, #17; MOVZ xS, #0; CASA xS, xT, [lock].
    value & !31 == 0xd280_0220
        && zero & !31 == 0xd280_0000
        && cas & 0xffe0_fc00 == 0xc8e0_7c00
        && (cas >> 5) & 31 == register
        && cas & 31 == value & 31
        && (cas >> 16) & 31 == zero & 31
}

pub(super) fn release(code: &[u32], pc: usize, register: u32, target: usize) -> bool {
    code.first_chunk::<2>().is_some_and(|[mov, call]| {
        *mov == 0xaa00_03e0 | (register << 16) && branch(*call, pc + 4) == Some(target)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_signed_branches_and_page_relative_addresses() {
        assert_eq!(branch(0x97ff_e884, 0x327f0), Some(0x2ca00));
        assert_eq!(branch(0x9400_0001, 0x1000), Some(0x1004));
        assert_eq!(branch(0x1400_0001, 0x1000), None);
        assert_eq!(
            address(0xf000_1ac8, 0x912b_0114, 0x3272c),
            Some((20, 0x38dac0))
        );
        assert_eq!(address(0xf000_1ac8, 0x912b_0134, 0x3272c), None);
        assert_eq!(address(0x9000_0000, 0x9140_0000, 0x1000), None);
    }

    #[test]
    fn lock_registers_and_release_target_must_match() {
        let code = [0xd280_0228, 0xd280_0002, 0xc8e2_7e88];
        assert!(acquire(&code, 20));
        assert!(!acquire(&code, 21));
        assert!(!acquire(&code[..2], 20));
        assert!(release(&[0xaa14_03e0, 0x97ff_e884], 0x327ec, 20, 0x2ca00));
        assert!(!release(&[0xaa14_03e0, 0x97ff_e884], 0x327ec, 21, 0x2ca00));
        assert!(!release(&[0xaa14_03e0, 0x97ff_e884], 0x327ec, 20, 0x2ca04));
    }
}
